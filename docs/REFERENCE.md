# PeterGuard reference

Full details. Quick start: [README](../README.md).

## Install (each machine)
Needs Node.js 22+ and git.

```sh
git clone -b stable https://github.com/GbN223/mcp-manager.git ~/mcp-manager
cd ~/mcp-manager
npm install --omit=dev              # native module for the OS credential store
node dashboard.mjs setup            # every detected agent
# or: node dashboard.mjs setup omp codex
```
Windows: double-click **Setup.cmd** instead (also creates a Desktop shortcut).

`setup` imports MCP servers (stdio and remote) from the agents' configs, points those agents at the proxy, and installs the `mcp-manager` skill. Restart the agents afterwards. Keep the folder where it is: agent configs reference `proxy.mjs` by absolute path.

### Database servers on a new machine
`setup` (without `--no-db`) adds each of these when the config has no server of that name, assigned to the agents it
sets up, with a 6-minute timeout so approvals fit. An existing entry is never changed.

- `sql-server` (the built-in server, SQL login). The login comes from, in this order: `--db <file>`;
  `peterguard-db.json` in the PeterGuard folder (only while there is no SQL profile); questions in the terminal
  (Enter on *Server* skips).
- `local-sql-server` (Windows only): `servers/local-sql-server/server.py`, run by `uv`, Windows authentication.
  `LOCAL_SQL_SERVER` is the installed instance (`localhost`, or `localhost\<instance>` without a default one). Missing
  `uv` or `ODBC Driver 17/18 for SQL Server` is installed with winget (UAC may prompt).

`setup` ends by health-checking both (`SELECT 1`). To move logins: `node dashboard.mjs db export [file]` writes every
SQL profile with its password, encrypted with a passphrase you choose (same format as `secrets export`); load it with
`db import [file]` or by running `setup` with the file in place, then delete the file.

It then runs `secrets migrate` once: passwords, tokens and keys the import brought into `config.json` move to the
vault, and so do the ones left in backups (`<agent config>.bak-*`, `~/.mcp-manager/config.json.bak*`): each value
goes to the vault (reusing an entry with the same value, else `backups/<file>/<KEY>`) and the backup keeps
`vault:<id>`. Double-quoted (JSON/TOML) and TOML literal single-quoted secret values are scrubbed. Live agent
configs of servers that PeterGuard does not run are only listed, since an agent cannot read vault references.
Running it again finds nothing; the report shows names, never values.

Update: **Tools → Check for updates**, or `node dashboard.mjs update` (`--check` only lists the new commits). GitHub
Actions runs the tests on every push to `main` and moves the branch `stable` to each commit that passes; the update
fast-forwards this git clone to `stable`, also when it is on `main` (on any other branch: to the newest commit of that
branch), and installs packages when `package.json` or `package-lock.json` changed; then open PeterGuard again and
restart your agents. It refuses a folder that is not a git clone or has commits of its own, and local edits it would
overwrite stop it. In Boundary Mode, run `git pull origin stable` in your checkout yourself and approve the new code.
Your data in `~/.mcp-manager/` is untouched.

### Claude Code plugin (optional: `/mcp-manager` command + skill)
```sh
claude plugin marketplace add GbN223/mcp-manager
claude plugin install mcp-manager@mcp-manager
```
Still run `setup` from the cloned folder so the proxy path stays stable across plugin updates.

## Daily use
- Dashboard: Desktop shortcut **PeterGuard**, `Open PeterGuard.cmd`, `./open.sh` or `node dashboard.mjs open`. Each run creates a new access code (stored in `~/.mcp-manager/dashboard.token`) and opens the link that carries it; `serve` prints that link instead. Other programs and users on the machine cannot use the dashboard API without it.
- Tabs: **Call log** (arguments / sent to AI, results shown as tables; 10 per page or *Load all*), **Agents** (install/uninstall per agent; per-repo **Projects**), **MCP servers**, **SQL profiles**, **Data masking**, **Tools** (doctor, actions).

## Databases and access
**MCP servers → + Add database** picks a type (SQL Server/Azure SQL, PostgreSQL, MySQL/MariaDB, MongoDB, SQLite),
fills in suggested values (port, SSL, default user…), marks required fields, and stores passwords and connection
strings in the vault. No database package has to be on the computer beforehand: the rest run through `npx`,
PostgreSQL and SQLite through `uvx` ([uv](https://docs.astral.sh/uv/), installed with winget on **Add** when Windows
lacks it; in Boundary Mode and on other systems install it yourself). After adding, the dashboard starts the server
once, so the download (minutes on a first run) happens then and not within an agent's start timeout, and says when it
does not start. SQLite is run with `mcp<2`: its package does not start with the 2.x SDK.

The connection of an added database (fields and Access) is edited on the **SQL profiles** tab; its card under **MCP
servers** shows no database settings. **Access** (there, or per profile for the SQL server) is enforced by the server
that runs the queries:

| Type | Read only | Confirm each write | Read & write |
|---|---|---|---|
| SQL Server | `MSSQL_READ_ONLY=true` | `MSSQL_READ_ONLY=false`, `MSSQL_WRITE_CONFIRMATION=elicit` | `MSSQL_READ_ONLY=false` |
| PostgreSQL | `--access-mode=restricted` | — | `--access-mode=unrestricted` |
| MySQL | `ALLOW_INSERT/UPDATE/DELETE_OPERATION=false` | — | `…=true` |
| MongoDB | `MDB_MCP_READ_ONLY=true` | — | `MDB_MCP_READ_ONLY=false` |
| SQLite (no switch of its own) | `SQLITE_READ_ONLY=true`: the proxy passes only `read_query`, `list_tables`, `describe_table`, `append_insight` | — | `SQLITE_READ_ONLY=false` |
| Built-in SQL server (per profile) | `MSSQL_READ_ONLY=true`: see below | — | `MSSQL_READ_ONLY=false` or unset |

A read-only profile of the built-in server runs only batches that start with `SELECT`, `WITH`, `DECLARE`, `SET`,
`IF`, `PRINT` or `USE` and hold no word that writes or runs other code (`INSERT`, `INTO`, `EXEC`, `OPENQUERY`, `sp_…`
and the rest; comments, strings and quoted names are not read, so a column of such a name goes in `[brackets]`), and
rolls back every batch it runs. This is a filter in PeterGuard, not a permission: a database login that only has read
rights is the sure limit (`doctor` warns when a read-only profile's login can write).

A change applies when the server restarts (new agent session, or a profile switch). **Approval** on any server
card adds the policy rule `server | * | allow|ask|deny` (see Call guard).
For SQL Server, **Databases** on a profile chooses what that one profile reaches: all databases the login can open
(`MSSQL_ALLOWED_DATABASES` unset; tools pick one with their `database` argument), only its default database, or a list.

## Built-in SQL server
`servers/sql-server/main.mjs` (formerly the `@gbn223/dba-workflow` plugin). Configure it as a server named like
`sql.server` (default `sql-server`) with `command: node`, `args: ["{{MCP_MANAGER_ROOT}}/servers/sql-server/main.mjs"]`
(the placeholder expands to this folder). Connection settings come only from env: `DB_SERVER`, `DB_USER`,
`DB_PASSWORD` (a vault secret), `DB_DATABASE_NAME`, `DB_ENCRYPT`, `DB_TRUST_SERVER_CERTIFICATE`; keep them in a SQL
profile to switch servers per session. Encryption is on and server certificates are verified unless
`DB_TRUST_SERVER_CERTIFICATE=true` (insecure; `doctor` warns when a profile sets that or `DB_ENCRYPT=false`).
`execute_sql_query` runs the batch as given; the login's grants are the only limit. It returns every result set of the
batch (the first 20). Live check:
`node dashboard.mjs run sql-server -- node test/sql-server.live.mjs`.

## Masking
`mask.mjs` is the only engine: the proxy applies it to everything a server sends towards the AI (and to the call
log); the SQL server applies it to result rows before formatting, so column names are exact. A column, JSON key or
table header named like personal data (table below) has its values masked, by default into keyed tokens (equal input,
equal token; join and group on them, filter on raw values in SQL). A sensitive key passes its kind into nested objects and arrays
(e.g. `customer_name: { first, last }` is masked leaf by leaf); passwords, tokens and keys become `[REDACTED]`.
Inside any other text, emails, AU/VN phones, Luhn-valid card numbers, citizen ID numbers, health insurance card
numbers, number plates and Vietnamese full names (`Nguyễn Văn …`, or after `anh`, `chị`, `khách hàng`…) become
tokens, and so do CMND, passport, tax, social insurance, bank account numbers and birth dates written after their
label (`STK …`, `sinh ngày …`). `…Id`, `Is…`/`Has…` and metadata columns (`…Type`, `…Status`, `…Date`, `…Code`, …)
get only that text scan, because the query chooses the name (`SELECT Email AS xId`), unless the name itself says
what it holds (`NationalID`, `MaritalStatus`, `Postcode`, `Medicare_ID`) or is listed in full under *Extra columns*.

**Aliases.** `SELECT CCCD AS x`, `x = HoTen`, `CONCAT(HoDem, Ten) AS x`, `sql:column("CCCD")` inside XQuery, also
through CTEs, subqueries and variables:
the output column is masked like its source (`mask-sql.mjs` reads the `query` argument of the call). `COUNT` and
`CASE` conditions are left readable. Not traced: names a stored procedure or view gives its columns, CTE column lists
(`WITH c (a) AS …`), the later branches of a `UNION`, and `SELECT INTO` a table queried in a later call. Strict mode
covers those.

### Vietnam: personal data protection
Law 91/2025/QH15 and Decree 356/2025/NĐ-CP, in force since 1 January 2026. Column rules read English and Vietnamese
names in any style (`HoTen`, `ho_ten`, `Họ tên`):

| Category (Decree 356) | Token |
|---|---|
| Name, other names, names of relatives (art. 3.1, 3.9) | `NAME_` |
| Date of birth or death (3.2) | `DOB_` |
| Places of birth and residence, hometown, address (3.4) | `ADDR_` |
| Phone, citizen ID, passport, driving licence, number plate (3.7) | `PHONE_` `IDNO_` `PLATE_` `VIN_` |
| Email, digital account names (3.10, 3.11) | `EMAIL_` `ACCT_` |
| Gender, nationality, marital status, photo (3.3, 3.5, 3.6, 3.8) | `PII_` |
| Ethnicity, belief, politics, health, biometrics, sex life, crime, location (art. 4 a–h) | `SENS_` |
| Login secrets; bank account and card; salary, income, credit (4 i, k) | `[REDACTED]`, `BANK_` `CARD_` `SENS_` |

### Masked data is still personal data
**Treat everything the AI receives through PeterGuard as personal data, in every mode. Masking lowers the risk; it
does not take the data outside the Law.**

| Term | Meaning | Still personal data? |
|---|---|---|
| Mã hoá (encryption) | readable again with a key | yes (Law art. 12.1) |
| Băm (hashing) | one-way | depends on the case |
| Ẩn danh (pseudonymisation) | identifying data kept apart, linkable again through an ID or key (Decree 356 art. 9.3c) | yes |
| Khử nhận dạng (de-identification) | changed or deleted so that it cannot identify, or help identify, a person (Law art. 2.11) | no (art. 2.1) |

The handbook on the Law by the Ministry of Public Security's cybersecurity department (A05) reads *ẩn danh* as
pseudonymisation that the Law still protects, and says masking is not by itself de-identification. The handbook is
guidance, not a legal instrument. PeterGuard's output is pseudonymised:
- the originals, and in token modes the key, stay with you;
- a row keeps its other columns, which together may point at one person (the only car of a model sold by one dealer
  on one day), even with every identifier removed;
- an agent can probe with `WHERE` conditions and confirm who a row is, which counts as re-identification.

So with an AI service hosted abroad, masked real data is still a cross-border transfer (art. 20.1c): an impact
assessment dossier within 60 days (art. 20.2), a data processing agreement with the recipient, and a legal basis
(consent, art. 9, or an exception of art. 19). The relief for small and start-up businesses (art. 38) covers arts. 21,
22 and 33.2, not art. 20. To stay outside: let the agent work on wholly synthetic test data, or show it only
aggregates over groups large enough that no one can be picked out.

Detection also goes by names and patterns, so it can miss: free-form notes, names without a Vietnamese surname
pattern, images and files, and anything the agent reads without PeterGuard. Use **Strict**, read the call log, and give
the database login only what it needs. Consent, impact assessments, notification of breaches and the other duties of
the Law stay with you. This is not legal advice.

### Masked values
Data masking tab → *Masked values* (`mask.tokens`). It changes what a masked value looks like, not what is masked:

| Setting | The AI sees | Effect |
|---|---|---|
| `stable` (default) | `NAME_3fa1…` | equal values keep one token in every session, so records can be linked across sessions |
| `session` | `NAME_9c0e…` | equal values keep one token within one MCP server connection; other sessions and other servers give other tokens |
| `redact` | `[NAME_REDACTED]` | nothing to link or compare: count, group and join in SQL |

Passwords, tokens and keys are `[REDACTED]` in all three. Aliases of hidden schema names stay stable.

Settings (Data masking tab): extra column words (masked as `PII_…`), keep words (never masked nor scanned), strict mode,
regex patterns
(applied last; patterns are validated against catastrophic nesting/backreferences and capped in length). The HMAC
key is the vault entry `mask/hmac-key`, created on first use; tokens already masked are never masked again. Tokens
are 64-bit deterministic pseudonyms, not encryption: they are stable while the key is unchanged, can be guessed
for low-entropy values, and a value that already looks like a token is passed through. Old 10-hex tokens are still
recognised and left untouched.

*Strict mode* covers result columns of the built-in SQL server, markdown/CSV tables of any server and JSON rows (a
top-level array, or the array under `rows`, `records`, `recordset(s)` or `data`; a top-level list of schema objects is
masked too): unknown columns,
aliases and expressions become `PII_…` tokens, and a column named like an ID or metadata shows only values that say
nothing by themselves (booleans, dates, GUIDs, integers up to 8 digits, common status words); the rest become tokens.
Not covered: other JSON shapes (column rules and value scan only) and an alias that contains a keep word, so keep those words
specific. An agent can also probe with `WHERE` conditions; only the
database login's permissions stop that.

**Which columns are masked** (Data masking tab) lists the built-in kinds with example names, checks any column names
you type against the settings on screen, and shows the cached column names of each *Hide all* profile, gathered from
every database the profile can reach. **Load columns** reads them on demand for a profile without *Hide all*
(names only, kept in `column-names/` in the data folder). Untick a column a built-in rule caught to stop masking that exact name
(`mask.unmask`, all databases; its values are still scanned, and secrets stay redacted).

`LEN(column)` / `DATALENGTH(column)` of a stored, non-secret column is not masked when given a neutral alias (`AS n`):
the AI can check for malformed values without seeing them.

**Hidden schema names** (Data masking tab, `mask.hide`): listed tables and columns reach the AI as keyed aliases
— `Customer.Salary` → `t_3fa1c2d4e5.c_money_91bc07a1b2` — in results, keys, errors and definitions (tools,
prompts, resources); the AI's tool calls are mapped back to the real names before the server, the guard and the
call log see them. An error message keeps the names the AI itself typed in that call (`Invalid object name
'Customer'`, not its alias); every other hidden name in it is still aliased.
Lines: `Table`, `Table.Column`, `.Column` (any table), optional `:hint` (`date`, `money`, `id`,
`flag`, `text`; guessed from the name otherwise). Names may contain spaces (`.Họ tên`). Hidden names are a
precaution of your own: the Law protects personal data, not schema names. Aliases are 40-bit HMAC-derived (collisions extend the digest);
Names are replaced in everything the AI gets, SQL literals included. Schema metadata (column names in tool output,
types, PK/defaults, table count) is not hidden unless those names are in the hide list; `describe_table` shows
structure. The agent's own reply to you still carries aliases (PeterGuard never sees it): paste it into *Decode* on
that tab or run `node dashboard.mjs decode [file]`. Only whole names are replaced; names built inside dynamic SQL
strings are not caught. Opaque names cost the AI accuracy, so hide only what is sensitive.

**Decode AI replies** (Data masking tab, `mask.reveal`): the reply on your screen shows real names and values, while
the model and the saved session keep aliases and tokens. PeterGuard never sees a model's reply, so this is done by
the agent: omp through `omp-reveal.mjs` (assistant text renderer; the setting `extensionRenderers.assistantText` is
turned on), Claude Code through a `MessageDisplay` hook (`reveal.mjs --claude-hook`). Antigravity and Codex hooks
cannot change a reply: their `Stop` hook (`reveal.mjs --stop-hook`) saves replies that hold an alias or token, as
the model wrote them, in `~/.mcp-manager/replies/`, and the dashboard's *Replies* tab decodes them when you look.
Codex runs the hook only after you trust it in `/hooks`. Saving the mask settings again installs missing hooks. Tool output in the agent's own views stays masked. While it is on,
every masked token is kept with its value in `~/.mcp-manager/tokens/`, encrypted with the log key and pruned with
the call logs; switching it off deletes them. `[REDACTED]` and `[NAME_REDACTED]` have no way back. In the AI's tool
calls, aliases of hidden names are also turned back inside SQL literals and bound values; tokens of masked values
are not, or a query could hand a personal value to the model. Not supported in Boundary Mode: the agent cannot open
the vault there.

**Hide all** (SQL profiles tab, per profile, `sql.hideAll`): every table and column name of that profile's
database is hidden, without listing them. On the session's first call with that profile the proxy reads the names
from `INFORMATION_SCHEMA` (not shown to the AI) and keeps them for the session; SQL keywords and names under 3
characters stay readable. If the names cannot be read the call is refused. Names of other databases referenced by
three-part names are not covered. Decode knows these names too: they are cached in plaintext files under
`~/.mcp-manager/schema-names/` (not encrypted; removed when the profile is deleted or hide-all is turned off).
`doctor` reports cached/stale files.

**Call logs** (`~/.mcp-manager/logs/`): local JSONL files, plaintext (owner-only on POSIX) and not part of the
encrypted vault. They store results and arguments after masking, with SQL string-literal values in logged SQL
and bound parameter values replaced by `'?'` (tokens and query structure stay for auditing). Values in double quotes and numbers
written into the SQL text stay.

## Call guard
Settings in the Approvals tab (`policy` in config.json); running proxies apply changes within ~1 s.
- **Policy**: rules `server | tool | allow|ask|deny` (`*` = any; server+tool beats server+`*` beats `*`+tool). Without a rule, metadata tools the server marks `readOnlyHint` (e.g. `list_tables`, `describe_table`) are allowed and every other tool gets `writes` (default `ask`). The hint is not trusted for any call that carries a query/sql/statement/command text: every SQL query call asks.
- **YOLO**: for 1, 4 or 8 hours, calls that would be asked about run without asking; then the guard asks again (`policy.yoloUntil`). `deny` still denies. Local mode only. Where the policy says `allow`, nothing is asked with or without it.
- **Held calls**: an `ask` call is not run until you decide it. In Windows local mode, a call from omp is asked inside omp (selector with *Deny* preselected, Esc denies) and runs as soon as you approve it; this needs the extension `~/.omp/agent/extensions/mcp-manager-approval.ts`, written by `install omp`, which also raises shorter server timeouts in omp's `mcp.json` to 6 minutes (restart omp afterwards). The call waits up to 5 minutes, then stays in the Approvals tab. Other agents, omp sessions without a UI and calls over 2 000 characters or 30 lines get a native dialog, shown in full (Enter and Esc deny; calls over 100 000 characters are decided in the Approvals tab); managed mode decides only in the Approvals tab. Approval is never delegated to MCP elicitation (the agent could answer it itself). An agent that is told a call was held asks you, and retries the exact call within 10 minutes. Choices:
  - *Approve once*: that exact call (same arguments).
  - *Same kind, this session*: later calls of that tool whose arguments have the same shape — SQL text with literals and spacing ignored (`WHERE id = 5` ≈ `WHERE id = 7`), other values by type only. Only plain SELECT/INSERT/UPDATE/DELETE/MERGE text is reduced to a shape; dynamic SQL (`EXEC`, `sp_…`), SQL with comments, backslashes, `$` or `#`, shell commands and scripts cover only the exact same arguments.
  - *All from this session*: every `ask` call of that server from that agent session, except switching the SQL profile.
  - *Deny*.
  Approvals hold only for the SQL profile they were given on, and `mgr_switch_sql_server` to another profile goes through the policy like any call (allow it with a rule `sql-server | mgr_switch_sql_server | allow`).
  Session approvals end with the session; while it runs, the Approvals tab lists them (*Session approvals*) with *Revoke* per kind and *Revoke all*: the session is asked again on its next call. `session-approval` events show in the call log.
- **Why a call ran**: every call that reached the server is logged with `why` (open the row, or hover its *ok*): `read-only tool`, `rule server/tool`, `tools not marked read-only: allow`, `YOLO`, `session approval: …`, or `you approved …` with where (omp dialog, Windows dialog, dashboard).
- **Policy changes**: every save that changes `policy` adds a `policy-changed` entry to the call log with old → new values and the rules added or removed, whether it came from the dashboard, the command line or an accepted outside edit. SQL profile access and masking settings are not part of `policy` and are not logged this way.
- **Protocol**: JSON-RPC batches, a `tools/call` without an id and a request id that is still in use are refused, since the guard and masking work per request.
- **Tool catalog**: `tools/list` is never hidden or put up for approval; only tool calls are gated.
- **Validation**: arguments that do not match the tool's `inputSchema` are refused before the server sees them.
State: `~/.mcp-manager/guard/` (`approvals/`, `sessions/`, `catalog/<server>.json`).

## Config integrity (an agent editing the settings)
An agent with a shell runs as you and can edit `~/.mcp-manager/config.json` directly, e.g. to switch Access to
write or turn masking off. Every save PeterGuard makes signs the file (HMAC-SHA256, key `config/hmac-key` in the
vault), keeps the signed copy in `config.trusted.json` and records the signature in force in the vault
(`config/current-signature`), so an older signed config put back counts as a change too. A change made anywhere else:
- is **not applied**: running proxies keep their settings, a new session starts with the last signed copy (and
  refuses to start when there is none); doctor and actions also run only signed settings;
- is logged (`config-tampered`) and shown at the top of the dashboard with a diff (secret values as `***`);
- blocks saving until you **Revert** (restore the signed copy) or **Accept** it (only if you made it).

A config written before this check existed is signed when the dashboard starts; one that was signed before
(`config.trusted.json`, a signature or a signing key is there) never counts as such. In local mode the limits, which
`doctor` reports, are:
- the signature is as safe as the vault: in OS-credential-store mode any program of your user can read the key
  (and every secret). With a passphrase the key is out of reach while the vault is locked;
- a program of your user can put back `config.json` together with the `secrets.enc` of the same moment, or wipe the
  whole data folder; neither is detectable from inside it (Boundary Mode keeps the ones in force elsewhere);
- the dashboard API works for whoever can read `dashboard.token`;
- an agent can still start a database client itself or edit its own MCP config. Doctor lists agent configs that run
  a managed server without the proxy, plaintext secrets in config.json, and SQL Server logins that can write while
  the connection is Read only. The real barrier is a database login with read permissions only.

**Boundary Mode** (Windows) puts the trusted side in elevated processes (High integrity) while agents stay at medium
integrity. Your data stays in `~/.mcp-manager`; what is protected is the key, the settings in force and the code.
`C:\ProgramData\MCP-Manager\<id>`, which only administrators can change, holds:
- `app-<version>\`: a copy of PeterGuard with its own `node.exe` and `node_modules`. Everything elevated runs from the one
  named in `current`, with an environment recorded when it was installed, so neither the checkout nor your user
  environment (`NODE_OPTIONS`, `PATH`, …) can bring code into it;
- `state\`, readable by administrators only: the config and vault in force, held calls, session approvals, tokens. Every
  change of config and vault is copied to `~/.mcp-manager` right away; editing, deleting or replacing those copies has no
  effect while the mode is on;
- `enabled`: the switch. Turning the mode off removes this file and stops the broker; no data is moved.

How it works:
- it needs a **vault passphrase**. The first unlock after enabling changes the vault key, since any program could have read
  the earlier one. While unlocked, the key is in the OS credential store only as ciphertext, which `state\` opens. After
  signing in to Windows, open PeterGuard and enter the passphrase; until then no MCP server starts;
- **call logs** in `~/.mcp-manager/logs` are encrypted from then on, line by line, with a key in the vault. Older lines stay
  as they are. The cache of table and column names is kept in `state\`;
- a broker listens on `\\.\pipe\mcp-manager-boundary-<id>` and runs the real proxy, guard and approval dialogs. The
  agent-facing `proxy.mjs` is only a bridge to it and fails closed when it is down. `~/.mcp-manager-boundary.json` holds
  the pipe key, which keeps other Windows users out; a logon task `PeterGuard Boundary <id>` starts the broker;
- MCP servers, actions and `run` commands get no administrator rights: they cannot read `state\`, and the agent cannot read
  their memory or environment (integrity level "medium plus"). Only PeterGuard's own SQL server and remote bridge run
  with its rights. Servers see your environment as it was at the first enable;
- the dashboard opens in its own Edge or Chrome window, elevated, with a separate profile that can reach nothing but the
  dashboard. OAuth sign-in pages open in your normal browser;
- files in your own folders are written with your ordinary rights, not elevated. Log lines are the exception: PeterGuard
  appends them itself, after checking that the file is not reached through a link;
- YOLO is off.

**Updates.** Changing the checkout (`git pull`, an edit, an agent) changes nothing that runs elevated; only the bridge
`proxy.mjs`, with your ordinary rights, runs from there. **Approvals tab → Review new code** shows every changed line, every
changed package and new `PATH` folders, with hidden characters written out. What is installed is exactly what was shown.
Packages are downloaded from registry.npmjs.org by `package-lock.json` and checked against its sha512; the checkout's
`node_modules` is not used and no install script runs. The new version has to pass a self-check before it is used, and the
previous one comes back when the new broker or dashboard does not start. You enter the passphrase again afterwards.

Setup: **Approvals tab → Policy → Security boundary**, or
```sh
node dashboard.mjs boundary enable    # the first time installs the protected copy (about a minute, needs the network)
node dashboard.mjs boundary update    # open the window to review new code
node dashboard.mjs boundary status
node dashboard.mjs boundary disable   # the protected copy stays installed for the next enable
node dashboard.mjs boundary remove    # disable, and delete the protected folder
```
Restart running agent sessions afterwards. To check it on your machine without touching your data, run
`node test/boundary.live.mjs` in a terminal opened with "Run as administrator".

Limits:
- the **first `enable` trusts the checkout**, as does the first one after `boundary remove`: do it from a fresh clone, right
  after `npm ci`. That is also how the protected `node.exe` is renewed;
- you are the check on updates: code you approve runs with administrator rights;
- an agent can read `config.json` (server names, database hosts; secrets are references), read the vault's audit copy, and
  delete logs. Deleting the vault or config in `~/.mcp-manager` has no effect while the mode is on, but does once it is off:
  keep a backup (`secrets export`);
- secrets that were used before Boundary Mode may have been read then; change them if an agent you do not trust was running;
- the UAC prompt names "Windows Command Processor"; approve it only when you started the command yourself;
- an agent can still edit its own MCP config to call a database client directly (keep the DB login read-only and use the
  DB guard), and any program of yours can make calls through the pipe; the guard decides each one;
- MCP servers share one level: a malicious server could read another server's memory. A script that starts the built-in SQL
  server itself through `run` or an action gets default masking there, because it cannot read the config in force;
- a folder `C:\ProgramData\MCP-Manager` that PeterGuard did not create makes `enable` stop instead of using it. Data that an
  earlier version had moved there is set aside as `<id>.old-<time>`, never deleted.

**Administrator accounts.** Boundary Mode rests on UAC, and Microsoft does not treat UAC as a security boundary for
an administrator account: the agent's medium token is filtered, but the account can raise itself to High integrity.
That can happen through a known silent UAC bypass (auto-elevating Windows programs, at the default UAC level), through
a UAC prompt that the agent triggers and you approve with one click, or because the agent was started with "Run as
administrator" or UAC is off. At High integrity the agent can read the vault, edit policy and approve its own calls.
`doctor` reports:

| Check | Fail | Warn | Pass |
|---|---|---|---|
| `boundary: account and UAC` | UAC off (`EnableLUA=0`); admin elevates without a prompt (`ConsentPromptBehaviorAdmin=0`) | admin at the default level (`5`) or one-click consent (`2`/`4`); prompts off the secure desktop (`PromptOnSecureDesktop=0`); settings unreadable | admin asked for credentials (`1`/`3`) |
| `boundary: code` | elevated parts can be changed by other programs | the checkout differs from the protected copy | runs from the protected copy |
| `boundary: server rights` | an MCP server could read the protected data, or the launcher does not work | | tried with a real process |
| `boundary: agent token` | an agent-side proxy ran elevated in the last 7 days (logged by the broker) | | no elevated sessions |

The agent-side proxy reports its own token in the pipe handshake. An agent that is already elevated could hide this,
but by then it has crossed the boundary. The check exists to catch a misconfigured launch.

Boundary Mode runs the broker as the same Windows account at High integrity, so that account must be an
administrator; the setting that matters is how elevation is granted. To fix:
1. Set UAC to ask for credentials on the secure desktop (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`:
   `ConsentPromptBehaviorAdmin=1`, `PromptOnSecureDesktop=1`; Local Security Policy → "Behavior of the elevation prompt
   for administrators in Admin Approval Mode" → *Prompt for credentials on the secure desktop*). Silent bypasses then
   stop, and an agent-triggered prompt needs your password, not one click.
2. Never start an agent, terminal or IDE elevated.
3. Keep the database login limited to what it needs: that holds even if the boundary is crossed.

## DB guard (agents use the database only through PeterGuard)
`node dashboard.mjs guard <agent...>` (also done by `setup`) hooks the agent's shell and eval tools: a call is
refused, with a message telling the agent to use the MCP tools, when it
- runs a database client (`sqlcmd`, `osql`, `bcp`, `sqlpackage`, `psql`, `mysql`, `mongosh`, `sqlite3`…) or
  `Invoke-Sqlcmd` / `SqlConnection` / `System.Data.SqlClient`;
- loads a database driver inline (`node -e "require('mssql')"`, `python -c "import pyodbc"`) or in a script it runs
  (the script named in the command is read and checked, also behind a quoted path or a `cd`);
- carries a connection string (`Server=…;Database=…`, `mssql://user@…`);
- reaches PeterGuard's secrets (`dashboard.mjs run|secrets|import-env`, `vault.mjs`, `secrets.enc`);
- edits the guard's own hook files, or the omp approval extension (`omp-approval.mjs`, `mcp-manager-approval.ts`).

| Agent | Hook |
|---|---|
| Claude Code | `PreToolUse` in `~/.claude/settings.json` |
| Codex | `PreToolUse` in `~/.codex/hooks.json` (trust the new hook in Codex when asked) |
| omp | extension `~/.omp/agent/extensions/mcp-manager-dbguard.ts` |
| Antigravity | no pre-tool hook API: only the skill's rule |

Restart the agent after `guard` / `unguard`. The guard runs as your user, like the agent: it stops an agent that
uses its tools as given, not one that sets out to evade it (an import chain, an encoded command). The barrier that
holds is the database login: give the MCP server's login only the databases and permissions it needs, and keep your
own sysadmin Windows login away from agents where you can.

## Commands
| Command | Does |
|---|---|
| `open` / `serve` | dashboard + browser / dashboard only |
| `setup [agent...] [--exclusive] [--db <file>] [--no-db]` | import + add missing database servers + install proxy + install skill |
| `db export [file]` / `db import [file]` | move SQL profiles and passwords between machines (passphrase-encrypted) |
| `agents` | list agents, config files, proxied servers |
| `import [agent...]` | import MCP servers (stdio and remote) |
| `install <agent...>` / `uninstall <agent...>` | route through proxy / restore original commands |
| `skill <agent...>` | install the skill into the agent's skills folder |
| `guard <agent...>` / `unguard <agent...>` | install / remove the DB guard hook (see DB guard) |
| `run <server> [--profile P] -- <command...>` | run a command with the server's env (active SQL profile applied, secrets decrypted) |
| `import-env <server\|profile:NAME> <file>` | copy `KEY=VALUE` lines into a server or SQL profile; secret-named keys go to the vault |
| `secrets list` / `set <id>` / `delete <id>` | vault ids and their users / store a value (prompted) / remove an unused one |
| `secrets migrate` | move plaintext secret-named values out of `config.json` and `*.bak-*` backups into the vault (also run by `setup`) |
| `secrets export <file>` / `import <file>` | passphrase-encrypted backup / merge a backup back |
| `project add <dir> [--hosts a,b] [--servers s1,s2]` | register a repo for project-level configs (hosts `opencode`, `claude`, `codex`, `grok`, `zcode`; default: detected `.<host>` folders) |
| `project install <dir>` / `uninstall <dir>` / `remove <dir>` | write proxied entries into `.opencode/opencode.json`, `.mcp.json`, `.codex/config.toml`, `.grok/config.toml`, `.zcode/mcp.json` / remove them / remove and forget the project |
| `projects` | each project's hosts and per-server status (`proxied`, `missing`, `other`) |
| `doctor [server...]` | check vault references, start each enabled server (MCP handshake + `tools/list`, `SELECT 1` on the SQL server), check project configs; exit 1 on any failure |
| `update [--check]` | bring this git clone to the newest PeterGuard (`--check`: only list what is new) |
| `actions` / `action <name> [--cwd <dir>] [-- args...]` | list / run a configured action (`config.json` `"actions": { name: { label, server, cwd, command, args } }`) with its server's env, in `<dir>` instead of its `cwd` when given (the Tools tab has a folder field and **Browse…** for this); exit code passes through |
| `boundary status` / `enable` / `update` / `disable` / `remove` | show / turn on / review new code / turn off / turn off and delete the protected copy (see Boundary Mode) |

Agents and files:

| Agent | MCP config | Skills |
|---|---|---|
| omp | `~/.omp/agent/mcp.json` | `~/.omp/agent/skills` |
| Claude Code | `~/.claude.json` (user scope) | `~/.claude/skills` |
| Codex | `~/.codex/config.toml` | `~/.codex/skills` |
| Antigravity | `~/.gemini/config/mcp_config.json` | `~/.gemini/config/skills` |

Every write leaves `<file>.bak-<timestamp>`.

## Secrets
Env values whose name contains `PASS`, `PWD`, `SECRET`, `TOKEN`, `KEY` (not `KEYS`), `AUTH`, `CREDENTIAL`, `CONN_STR`,
`DATABASE_URL`/`DATABASE_URI`, `URL`/`URI`/`DSN` (as a word), `COOKIE`, `SESSION` (not timeout/count flags) or `CERT`
(not `SERVER_CERTIFICATE` TLS toggles) never stay in `config.json`: typed in the dashboard (or brought in by
`import-env` / `secrets migrate`) they go to `~/.mcp-manager/secrets.enc`, and the config keeps a reference
`vault:<scope>/<KEY>`. References are scoped to where they live (`servers/<name>` and its `/headers`, `/oauth`,
`profiles/<profile>`); a reference to another scope or to an internal key (`config/*`, `mask/*`, `oauth/*`,
`backups/*`) is rejected when saving, importing and resolving (`doctor` flags old bad references). The proxy and
`run` decrypt the references when they start a process; nothing else sees the values (the dashboard shows `***`).
Only the vault and passphrase backups are encrypted: `config.json`, call logs, cached schema names and the
database itself are not (Boundary Mode encrypts new call logs too). The OS credential store (local mode) is readable by any program running as your user;
use passphrase-protected vault protection or Boundary Mode for a stronger boundary.

- `secrets.enc`: AES-256-GCM over the `{ id: value }` map, a fresh 12-byte IV per save.
- Master key: 32 random bytes in the OS credential store (Windows Credential Manager, macOS Keychain, Secret Service),
  service `mcp-manager`, account `master-key:<data dir>`. It is never written to disk, so the vault file alone (OneDrive,
  backups, a stray commit) is useless. Any program running as your OS user can still ask the store for it.
- Backup: `secrets export <file>` encrypts the secrets with a passphrase (PBKDF2-SHA256, 600 000 iterations, random salt,
  AES-256-GCM). `secrets import <file>` merges it back; on a new machine, or after the credential was lost, it creates a
  new master key and keeps the unreadable old vault as `secrets.enc.orphan-<ts>`. Without the master key and without a
  backup the secrets are gone.
- Passphrase mode (`secrets protect`, or Vault tab → Protect): the key becomes PBKDF2-SHA256(passphrase, salt in the
  file) and the OS-stored master key is deleted. The vault is locked until you open PeterGuard and type the passphrase;
  the unlock lives as a session key in the credential store, tied to the dashboard process and `vault.lockAfterHours`
  (12), and ends when the dashboard stops, on Lock, or at expiry. While locked the proxy starts no server at all and
  stops running ones within ~5 s; CLI commands ask for the passphrase in a terminal. A passphrase vault file can be
  copied to another machine and opened there with the same passphrase.
- Audit: every decryption, change, unlock (also failed ones) and lock is appended to `audit/vault-<date>.jsonl` with
  the ids, the process (`proxy:<server>`, `remote:<server>`, `dashboard`, `cli:<cmd>`) and its pid; never the values.
  See the Vault tab or `secrets audit [date]`.

## Exclusive mode (only through MCP Manager)
On a new machine: `node dashboard.mjs setup --exclusive`. It imports every MCP entry of every detected agent:
stdio servers, Streamable HTTP and SSE servers (Claude/omp `type` + `url`, Gemini-style `httpUrl`/`serverUrl`/`url`,
Codex `url` + `http_headers` + `bearer_token_env_var`, the token read from this machine's env). Secret-named env and
header values go straight to the vault. Each agent then keeps only proxied entries; entries that cannot be imported
(no url, plain `http://` to another host) are removed, with `.bak-<ts>` copies of every agent config.
`config.exclusive` (Agents tab): `off`; `warn` flags entries that bypass MCP Manager (dashboard header, `doctor` fails);
`enforce` pulls them back every minute while the dashboard runs. `node dashboard.mjs enforce` does it once.
Restart agents after a change. Project-level configs (`project …`) are not covered.

## Remote servers
A server with `url` (Streamable HTTP; `https://`, or `http://` to localhost) runs through the proxy as the bridge
`remote.mjs`, so logging, masking and the call guard apply. `headers` values may be vault references (an
`Authorization` header typed in the dashboard goes to the vault). With `oauth` (`clientId`, `clientSecret`, `scope`,
all optional) the MCP servers tab shows **Sign in**: authorization code + PKCE in your browser, dynamic client
registration when no client id is set, redirect to `http://127.0.0.1:<port>/oauth/callback`. Tokens and the registered
client live in the vault (`oauth/<server>/tokens`, `oauth/<server>/client`) and are refreshed there.

## Data
`~/.mcp-manager/config.json` (servers, SQL profiles, masking rules; secret values only as `vault:` references),
`secrets.enc` (the encrypted vault), `schema-names/` (plaintext cache for Decode) and `logs/` (masked tool output,
SQL literals redacted) stay local and are git-ignored. On macOS/Linux they are created owner-only (`0700`/`0600`).
Config edits outside PeterGuard are rejected (signed config); in local mode any program running as your user can
still read files and the OS credential store, so the real barrier is OS accounts/Boundary Mode and read-only
database logins. Set `MCP_MANAGER_HOME` to move the data dir (each data dir gets its own master key). Remote
servers (Streamable HTTP / SSE) in agent configs are imported along with stdio ones; see Remote servers.

