# Security model

buzz-beacon-agent-plugin starts processes on your server because a request told it to. Read this before you expose it.

## What it protects, and how

| Risk | Control |
| --- | --- |
| A stranger calls the API | Every endpoint but `/health` needs the bearer token (constant-time compared). The service listens on `127.0.0.1`; you put HTTPS in front of it. |
| Someone with the token creates agents as someone else | `/activate` needs the owner's own signature (NIP-OA) over the agent's public key, verified with BIP-340 and checked against `owners`. Without it the agent is never started, and an unactivated agent is removed after `unactivated_ttl_secs`. |
| The agent's private key leaks | Keys are generated on the server and written mode 600. The desktop app never receives one. The API never returns a key. |
| A secret (API key) leaks | Secrets are sent only over the HTTPS call, stored in mode-600 files, never returned by `GET`, and never written to the audit log (variable names only). |
| An agent is pointed at a sensitive folder | "Existing folder" must resolve (after following symlinks) strictly inside `folder_roots`, cannot contain `..`, cannot be a root itself, and cannot be another agent's folder. |
| User input reaches a shell | Names are `[a-z][a-z0-9-]{1,30}`. Paths are quoted with single-quote escaping in the launcher. Environment values are written in systemd's double-quote form and checked for newlines. Nothing user-supplied is passed to a shell command line. |
| An agent's settings override its identity or the process environment | Variable names `BUZZ_*`, `PATH`, `HOME`, `SHELL`, `LD_*`, `DYLD_*`, `SYSTEMD_*` and a few others are refused. |

## What it does NOT protect against

- **A stolen token plus a stolen owner key.** Either alone is not enough, together they are.
- **A malicious or compromised agent you create.** An agent runs with the same Unix user as the service and can do whatever that user can. Run the service as a dedicated, low-privilege user if that matters to you.
- **Who can read the audit log and state files.** Anyone who can read `~/buzz-beacon-agent-plugin` as that user can read the secrets in it. Use filesystem permissions and disk encryption as you would for any server.
- **The harnesses themselves.** Installing, updating and signing in OpenCode, Codex and Claude Code is outside this project, and so is what those tools may do.
- **Exposure to the open internet.** There is no rate limiting beyond the request size limit. Keep it on a private network (for example Tailscale) or behind a reverse proxy you control.

## Reviewing before you deploy

The whole service is one file, `server/agent_host.py`, about 700 lines of standard-library Python. The parts worth reading are:

- `verify_auth_tag` and `schnorr_verify`: the owner check;
- `resolve_folder`: the folder rules;
- `validate_config` and `validate_env_vars`: what a request may set;
- `write_agent_files`, `render_env` and `launcher_text`: what is written to disk and how it is quoted.

## Reporting a problem

Please open a GitHub security advisory on this repository (Security tab, "Report a vulnerability"), or an issue if it is not sensitive. Do not include real keys or tokens in a report.
