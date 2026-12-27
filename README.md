# guacamole-mcp-server

MCP server that lets Claude Code run commands on servers reachable through
**Apache Guacamole**: Linux via **SSH** connections and Windows via **RDP connections with WinRM**
(**guacamole-winrm** extension). It also queries and administers Guacamole itself (connections,
groups, users and permissions), within the permissions of the configured user. Just ask:

> Analyse the server `web-server-01` to find out why nginx is returning 502

and Claude finds the connection in Guacamole, runs the commands through it and investigates. Or:

> Give the user `john` read access to every connection in the group `Clients/Linux/24410 - ACME`

## How it works — SSH (Linux)

Everything goes through Guacamole — the machine running the MCP server **does not need** to reach
the servers over SSH or know their credentials; access to the Guacamole web interface is enough.

1. Authenticates with the REST API (`/api/tokens`) and lists the connections in the tree of each
   *data source*.
2. Opens the WebSocket tunnel (`/websocket-tunnel`), just like the browser does.
3. Sends the command to the terminal through an inbound *pipe stream* named `STDIN`
   (the same mechanism `guacctl` uses).
4. Captures the output with the private OSC sequences of guacd's terminal
   (`ESC]482202;…` opens an outbound *pipe stream*, `ESC]482203;` closes it). The command is
   sent in base64 and wrapped like this:

   ```sh
    printf '\033]482202;2;guac-mcp-<id>\007'; eval "$(printf %s <base64> | base64 -d)" </dev/null 2>&1; printf '\n<rc-marker>%s\n' "$?"; printf '\033]482203;\007'
   ```

   This way the output arrives as text (stdout+stderr) along with the exit code, instead of pixels.

The SSH session stays open between calls (`cd` and variables persist) and is closed after a period
of inactivity.

## How it works — WinRM (Windows)

RDP connections with **Enable WinRM** checked (attribute `winrm-enabled=true`) use the endpoint
of the `guacamole-winrm` extension:
`POST /api/session/ext/{dataSource}/connections/{id}/execute` with `{command, cwd}`, which returns
`{stdout, stderr, exitCode, cwd}`. Host and credentials stay inside Guacamole.

- Commands are **PowerShell** (`list_connections` reports `"shell": "powershell"`).
- **Each call is a new PowerShell process**: only the current directory persists (the MCP server
  sends back the returned `cwd`); variables, functions and modules are lost. The MCP instructions
  tell Claude to combine dependent steps in the same command.
- Output only arrives at the end. If it takes longer than `timeout_seconds`, the MCP server stops
  waiting, but the command **keeps running** on Windows (the extension does not allow cancelling).
- Requires the version of the extension that runs the command as a dot-sourced script block with
  UTF-8 output; earlier versions discarded non-terminating errors and corrupted accented characters.
- The Guacamole user the MCP server logs in with needs **update** permission on the RDP connection
  (without it the extension does not reveal the host).

## Exposed tools

| Tool | Description |
|---|---|
| `list_connections(search?, include_all?)` | Lists SSH connections and RDP connections with WinRM (name, id, group, data source, `shell`) |
| `run_command(connection, command, timeout_seconds?, shell?)` | Runs a command and returns output + exit code. `connection` accepts an exact name, a unique part of the name, `group/name` or an identifier. `shell` (`posix`/`powershell`) declares the language of the command: if it does not match the connection, nothing is executed — this is what lets a security hook classify the command with the right grammar |
| `list_sessions()` | Sessions opened by the MCP server |
| `close_session(connection)` | Closes the session of a connection |

On timeout, over SSH the command receives Ctrl+C and the partial output is returned; for WinRM, see above.

### Guacamole administration

The tools below use the REST API (`/api/session/data/{dataSource}/...`) **as the configured
user**. Guacamole itself decides what is allowed: system permissions
(`ADMINISTER`, `CREATE_USER`, `CREATE_CONNECTION`...) and `UPDATE`/`DELETE`/`ADMINISTER` on each
object. What the user may not do comes back as an HTTP 403 error with the username. The same
server works for a read-only user and for an administrator; `get_current_user` shows the
permissions.

| Tool | Description |
|---|---|
| `get_current_user()` | The MCP server's user, its groups, system permissions and on how many objects it holds each permission |
| `get_connection(connection, history_limit?)` | Protocol, group, parameters (hostname, port, username...), attributes and latest sessions. Parameters require `UPDATE` on the connection |
| `list_connection_groups(search?)` | Connection groups with path, id, type and number of children |
| `list_active_connections(search?)` | Sessions open right now: connection, user, source IP, start time |
| `list_users(search?)` / `get_user(username, history_limit?, include_effective?)` | Users; details with groups, permissions (ids become names), effective permissions and latest logins |
| `list_user_groups(search?)` / `get_user_group(group)` | User groups; details with members, parent groups and permissions |
| `create_connection` / `update_connection` / `delete_connection` | Creates, renames, moves (`group`), changes the parameters and attributes of, or deletes a connection |
| `create_connection_group` / `update_connection_group` / `delete_connection_group` | Connection folders. A group with contents is not deleted (Guacamole would delete everything inside it) |
| `create_user` / `update_user` / `delete_user` | Users: password, enable/disable (`disabled`), attributes (name, e-mail, validity...) |
| `create_user_group` / `update_user_group` / `delete_user_group` | User groups |
| `update_group_members(group, add_users?, remove_users?, add_groups?, remove_groups?)` | Members of a group; `not_applied` lists what Guacamole ignored (name does not exist) |
| `update_permissions(target_type, target?, grant?, revoke?, user? \| user_group?)` | Grants or revokes permissions on a connection, connection group, user or user group, or system permissions |

- **Changes are merged.** Guacamole's `PUT` replaces the whole object (parameters, attributes,
  `disabled`); the MCP server reads the current object and changes only the given fields. `null`
  clears a parameter or attribute; booleans become `"true"`/empty, as Guacamole stores them.
- **Exact names for changes.** Reads accept a unique part of the name; changes require an exact name,
  `group/name` or identifier (connection), or a path, name or identifier (connection group).
- **Masked secrets.** Passwords, private keys, passphrases, the TOTP secret and the Keeper
  configuration are shown as `***`. A `***` value in a change is refused (it is the mask, not the value).
- **Sessions.** Changing or deleting a connection closes the session the MCP server has open on it;
  after a change, the next `run_command` already uses the new settings.
- **Safeguards.** The MCP server does not delete or disable its own user and does not move a group
  into itself.
- **Data source.** New users, groups and connections go to the first of
  `GUACAMOLE_DATA_SOURCES` or, without it, to the data source that authenticated the user (`mysql` on
  an installation with a database). With LDAP + MySQL, set `GUACAMOLE_DATA_SOURCES=mysql`.
- **No automatic defaults.** `create_connection` does not add parameters (session recording,
  drive, typescript): pass the ones your team's standard requires.
- Compatible with Guacamole 1.6 (`disabled` as a property) and earlier (`disabled` as an
  attribute).

## Installation

Only [uv](https://docs.astral.sh/uv/getting-started/installation/) is required — there is no need
to clone the repository. `uvx` downloads the code from Git, creates an isolated cached environment
(and installs Python 3.12 if missing) and runs the server locally, with **your** Guacamole
credentials.

```sh
claude mcp add guacamole \
  -e GUACAMOLE_URL=https://guacamole.example.com/guacamole \
  -e GUACAMOLE_USERNAME=your.username \
  -e GUACAMOLE_PASSWORD='your-password' \
  -- uvx --from git+https://github.com/lsgalves/guacamole-mcp-server@v0.3.0 guacamole-mcp-server
```

Or in `.mcp.json` (see `.mcp.json.example`). Avoid committing the password: use
`"GUACAMOLE_PASSWORD": "${GUACAMOLE_PASSWORD}"` and export the variable in your shell.

- **Private repository:** `uv` uses your machine's Git credentials. With an SSH key, use
  `git+ssh://git@github.com/lsgalves/guacamole-mcp-server.git@v0.3.0`.
- **Versions:** the `@v0.3.0` suffix pins a tag. To upgrade, change the tag in the configuration.
  Without a tag, `uvx` uses the default branch and keeps the downloaded version cached; run
  `uvx --refresh --from git+... guacamole-mcp-server` to fetch the latest one.

### Development

To run from a local clone (code changes take effect the next time the server starts):

```sh
claude mcp add guacamole -e ... -- uv run --project /path/to/guacamole-mcp-server guacamole-mcp-server
```

### Releasing a new version

Update `version` in `pyproject.toml`, commit and create the matching tag:

```sh
git tag v0.3.0 && git push origin v0.3.0
```

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `GUACAMOLE_URL` | — | Base URL, including the context path (e.g. `https://host/guacamole`) |
| `GUACAMOLE_USERNAME` / `GUACAMOLE_PASSWORD` | — | Guacamole user |
| `GUACAMOLE_VERIFY_SSL` | `true` | `false` for self-signed certificates |
| `GUACAMOLE_DATA_SOURCES` | all | E.g. `mysql,ldap` to restrict them |
| `GUACAMOLE_COMMAND_TIMEOUT` | `60` | Default timeout per command (s) |
| `GUACAMOLE_SESSION_IDLE_TIMEOUT` | `900` | Closes idle sessions after N s |
| `GUACAMOLE_LOG_LEVEL` | `WARNING` | Log on stderr |
| `MCP_TRANSPORT` | `stdio` | `http` to serve over Streamable HTTP (see below) |
| `MCP_HOST` / `MCP_PORT` | `127.0.0.1` / `8000` | Address for HTTP mode (endpoint at `/mcp`) |
| `MCP_ALLOWED_HOSTS` | — | Hosts accepted in the `Host` header (e.g. `mcp.example.com`); enables DNS rebinding protection |

## Central server over HTTP / Docker (ready, not recommended yet)

HTTP mode lets a single server run for the whole team:

```sh
cp .env.example .env   # fill in GUACAMOLE_* and MCP_ALLOWED_HOSTS
docker compose up -d --build
```

The container listens only on the host's loopback (`127.0.0.1:8000`); publish it through a reverse
proxy with HTTPS. Each person configures it like this:

```sh
claude mcp add --transport http guacamole https://mcp-guacamole.example.com/mcp
```

> **Warning — before using it in production:**
> - The endpoint **has no authentication**: anyone who can reach the URL can run commands
>   on every server the Guacamole user has access to.
> - All clients use the **same Guacamole user** (the audit trail does not identify who
>   ran the command) and **share the SSH sessions** (one client's `cd`/variables affect the others).
> - Sessions are kept in memory: run a single replica.
>
> Real-world use still needs per-user authentication (Guacamole credentials or token per
> request, or OAuth/SSO) with separate sessions for each user.

## Requirements and limitations (SSH)

- The SSH credentials must be **saved in the Guacamole connection** (no interactive login
  prompt) and the connection cannot be *read-only*.
- The remote shell must be POSIX (bash, sh, zsh, dash, ash) with `base64` and `printf`.
- guacd ≥ 1.1 (tested with guacamole/guacd **1.6.0**).
- Users with 2FA (TOTP/Duo) in Guacamole are not supported — use a service user.
- Commands cannot be interactive (stdin is `/dev/null`); use `--no-pager`, `top -b -n 1`, etc.
- Output is limited to 200 KB per command.
- Commands appear in Guacamole's session recordings, if enabled.

## Security

Claude Code asks for confirmation before each `run_command`, unless you allow the tool
(`mcp__guacamole__run_command`) in the permissions. Use a Guacamole user with access only to the
connections it needs and, ideally, SSH accounts with least privilege.

The administration tools reach as far as the configured user's permissions: with
`ADMINISTER`, it can create administrators, change the target of any connection and delete users.
Give administration permissions only to those who will administer through the MCP server, and do not
allow the write tools (`create_*`, `update_*`, `delete_*`) without confirmation.

## Tests

```sh
uv run pytest
```

## License

Copyright (C) 2026 Leonardo Galves

This program is free software: you can redistribute it and/or modify it under the terms of the
[GNU Affero General Public License](LICENSE) as published by the Free Software Foundation, either
version 3 of the License, or (at your option) any later version.

If you modify this server and make it available to users over a network, the AGPL requires that the
source code of the modified version be offered to those users.
