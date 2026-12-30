<p align="center">
  <img src="public/peter-guard-logo.png" alt="PeterGuard logo" width="120" height="120">
</p>
<h1 align="center">PeterGuard</h1>

A local proxy and dashboard that sits between your AI agents (**omp, Claude Code, Codex, Antigravity**) and their
MCP servers. You see every tool call, mask sensitive data before it leaves the machine, and approve risky calls.

```
agent ─► proxy.mjs <server> ─► real MCP server
             │ log + mask + guard
             ▼
  ~/.mcp-manager/logs ─► dashboard (http://127.0.0.1:4500)
```

## Features
- **Call log**: what each tool ran (e.g. the SQL) and what it returned, before the AI sees it.
- **Data masking**: emails, phones, names, ID, bank and card numbers… become tokens (stable or per session) or are
  removed; secrets become `[REDACTED]`. Column rules cover Vietnam's personal data categories (Decree 356/2025) in English and Vietnamese.
  Table/column names can be hidden too.
- **Call guard**: `allow / ask / deny` rules per server and tool; you approve held calls in the dashboard.
- **Secret vault**: passwords and tokens are encrypted (AES-256-GCM), not stored in config files.
- **One place for MCP servers**: add once, install into any agent (user-level or per repo).
- **Databases**: SQL Server (built in), PostgreSQL, MySQL, MongoDB, SQLite, with read-only switches.
- **DB guard**: stops agents from bypassing the proxy with `sqlcmd`, `psql`, inline drivers…
- **Skills**: import skills (and their guard hooks) from folders, git repos or another agent, and sync them into the
  agents you tick.
- **Boundary Mode** (Windows): keeps the vault key, policy and approvals behind UAC so agents cannot read or change them. Your data stays in place.

## Install
Needs Node.js 22+ and git.

```sh
git clone -b stable https://github.com/GbN223/mcp-manager.git ~/mcp-manager
cd ~/mcp-manager
npm install --omit=dev
node dashboard.mjs setup        # all detected agents, or: setup omp codex
```
On Windows you can double-click **Setup.cmd** instead; it installs Node.js with winget when it is missing.

`setup` imports your existing MCP servers, routes the agents through the proxy and moves secrets into the vault.
Restart your agents afterwards. Keep the folder in place, because agent configs point to it.

**Database servers.** When missing, `setup` also adds (skip with `--no-db`):
- `sql-server`: SQL login. `setup` asks for server, database, user and password.
- `local-sql-server` (Windows): this machine's SQL Server with your Windows account. `setup` installs `uv` and the
  ODBC driver with winget when missing.

To avoid typing logins again, run `node dashboard.mjs db export` on the old machine and copy `peterguard-db.json`
into the new machine's folder before `setup`.

Update: **Tools → Check for updates** (or `node dashboard.mjs update`) installs the newest version that passed the tests
(branch `stable`). Your data in `~/.mcp-manager/` stays as it is.

## Use
Open the dashboard with the **PeterGuard** desktop shortcut or `node dashboard.mjs open`.

| Command | Does |
|---|---|
| `open` | open the dashboard |
| `setup [agent...]` | import servers, add the database servers, install proxy and skill |
| `db export \| import [file]` | move SQL logins to another machine (passphrase-encrypted) |
| `doctor` | check vault, servers and configs |
| `run <server> -- <cmd>` | run a command with the server's env and secrets |
| `secrets list \| set \| export \| import` | manage the vault |
| `guard <agent...>` | install the DB guard hook |
| `boundary enable \| update \| disable \| status` | Windows Boundary Mode |

All commands: `node dashboard.mjs <command>`. Full list and details: [docs/REFERENCE.md](docs/REFERENCE.md).

## Skills
Dashboard → **Tools** → Skills. **Import** a folder or git URL (or **From omp / Claude Code…** to share what one agent
already has), tick the agents for each skill, **Sync**, then restart those agents. Unticking removes only copies
PeterGuard wrote; a hand-made skill with the same name is kept unless you tick **Overwrite own copies**.

A source is a folder with `<name>/SKILL.md` or `skills/<name>/SKILL.md`. A skill may also hold:

| File | Effect on sync |
|---|---|
| `guard.mjs` | installed as an omp extension, or a `PreToolUse` hook (`--hook claude` or `--hook codex`) |
| `omp-agents/*.md` | copied to omp's agent folder |
| frontmatter `agents: omp` | only those agents may receive it |

`{{SKILLS_DIR}}` and `{{MCP_MANAGER_ROOT}}` in skill files are filled at install.

A guard is code that runs on every tool call of the agent: import only sources you trust. Git sources are not
available in Boundary Mode.

## Security notes
- In normal mode, any program running as your OS user can read the OS credential store and local files.
  Use a vault passphrase or Boundary Mode for a stronger barrier.
- The most reliable protection is a **database login with only the permissions it needs**.
- Masking tokens are pseudonyms, not encryption. Masked data is still personal data under Vietnam's law.

## License
Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
