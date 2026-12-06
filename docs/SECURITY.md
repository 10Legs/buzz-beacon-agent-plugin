# Security model

buzz-beacon-agent-plugin starts processes on your server because a request told it to. Read this before you expose it.

## What it protects, and how

| Risk | Control |
| --- | --- |
| A stranger calls the API | Every endpoint but `/health`, the public `/plugin/` files and `/enroll/` needs a bearer token (constant-time compared): the shared admin token or a personal token from [Connect](ENROLLMENT.md) (stored as a SHA-256 hash only). The service listens on `127.0.0.1`; you put HTTPS in front of it. |
| Someone with the token creates agents as someone else | `/activate` needs the owner's own signature (NIP-OA) over the agent's public key, verified with BIP-340 and checked against `owners`. Without it the agent is never started, and an unactivated agent is removed after `unactivated_ttl_secs`. |
| The agent's private key leaks | Keys are generated on the server and written mode 600. The desktop app never receives one. The API never returns a key. |
| A secret (API key) leaks | Secrets are sent only over the HTTPS call, stored in mode-600 files, never returned by `GET`, and never written to the audit log (variable names only). |
| An agent is pointed at a sensitive folder | "Existing folder" must resolve (after following symlinks) strictly inside `folder_roots`, cannot contain `..`, cannot be a root itself, and cannot be another agent's folder. |
| User input reaches a shell | Names are `[a-z][a-z0-9-]{1,30}`. Paths are quoted with single-quote escaping in the launcher. Environment values are written in systemd's double-quote form and checked for newlines. Nothing user-supplied is passed to a shell command line. |
| An agent is pointed at an internal service or a hostile relay | `relay_url` must be `wss://host[:port]` with a public host name (see [Relay rules](#relay-rules)). Only the default relay and `extra_relays` are accepted unless the operator sets `allow_any_relay`. The relay is fixed at creation. |
| One person edits or deletes another person's agents | A personal token only reaches agents its holder created or owns (others answer 404), and activation needs the holder's own signature. The audit log records who (`by`). |
| Someone pretends to be a person to get a token | Connect trusts only a Buzz message whose id and signature the host verifies; the code is single use, 10 minutes, and unknown senders wait for the admin. Residual risk: being talked into DMing an attacker's code (see [ENROLLMENT.md](ENROLLMENT.md)). |
| An agent's settings override its identity or the process environment | Variable names `BUZZ_*`, `PATH`, `HOME`, `SHELL`, `LD_*`, `DYLD_*`, `SYSTEMD_*` and a few others are refused. |

## Relay rules

`POST /provision` takes an optional `relay_url`. It is accepted only if:

1. it is a string of the form `wss://host` or `wss://host:port` (port 1 to 65535); it is lower-cased and a trailing slash is dropped; anything with a path, query, fragment, credentials, whitespace or line breaks, or another scheme (`ws://`, `https://`), is rejected with 400;
2. the host is a name, not an IP address (including forms such as `2130706433` or `[::1]`), and not `localhost`, `*.localhost`, `*.local`, `*.internal` or `*.lan`;
3. the name resolves, and none of its addresses is loopback, link-local, multicast or unspecified (400 otherwise; so a public name cannot point an agent at the server or its LAN);
4. it is not in the deny file (`relay_deny_file`, default `<base_dir>/relays.deny`; 403, applies to the default relay too);
5. it is the default `relay_url`, or listed in `extra_relays`, or `allow_any_relay` is `true` (403 otherwise).

The default relay is not resolved. The first agent created for a relay that is neither the default, in `extra_relays`, nor already used by an agent writes a `new_relay` line to `audit.log`, so a new community appearing is visible. The relay is stored in the agent's state, written to its env file and never editable.

The owner check is separate and unchanged: `/activate` needs a NIP-OA tag signed by a key in `owners` over the agent's public key. The tag does not contain a relay, so `owners` applies to every relay the host accepts, and whether the agent is admitted to a community is decided by that community's relay.

## What it does NOT protect against

- **A stolen token plus a stolen owner key.** Either alone is not enough, together they are. A stolen personal token is limited to that person's agents and is revoked with `--revoke-user`.
- **A malicious or compromised agent you create.** An agent runs with the same Unix user as the service and can do whatever that user can. Run the service as a dedicated, low-privilege user if that matters to you.
- **Who can read the audit log and state files.** Anyone who can read `~/buzz-beacon-agent-plugin` as that user can read the secrets in it. Use filesystem permissions and disk encryption as you would for any server.
- **The harnesses themselves.** Installing, updating and signing in OpenCode, Codex and Claude Code is outside this project, and so is what those tools may do.
- **`allow_any_relay: true` is a trust decision.** Anyone with the token and an allowed owner key can make this machine open outbound connections to any public relay. The checks above stop internal targets, not hostile public ones; use the deny list and the `new_relay` audit line.
- **Exposure to the open internet.** There is no rate limiting beyond the request size limit. Keep it on a private network (for example Tailscale) or behind a reverse proxy you control.

## Reviewing before you deploy

The whole service is one file, `server/agent_host.py`, about 700 lines of standard-library Python. The parts worth reading are:

- `verify_auth_tag` and `schnorr_verify`: the owner check;
- `resolve_folder`: the folder rules;
- `norm_relay`, `check_relay_host` and `check_relay`: the relay rules;
- `validate_config` and `validate_env_vars`: what a request may set;
- `write_agent_files`, `render_env` and `launcher_text`: what is written to disk and how it is quoted.

## Reporting a problem

Please open a GitHub security advisory on this repository (Security tab, "Report a vulnerability"), or an issue if it is not sensitive. Do not include real keys or tokens in a report.
