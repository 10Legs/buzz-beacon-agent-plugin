# HTTP API

The service speaks JSON over HTTP on `127.0.0.1:<listen_port>`; you put HTTPS in front of it. Every endpoint except `/health`, the public `/plugin/` files and the public `/enroll/` routes (below) needs the header

```
Authorization: Bearer <token>
```

The token is either the shared admin token (the contents of the token file; it can be switched off with `"shared_token": false`) or a personal token made by Connect (starts with `bu1_`). A personal token reaches only the agents its owner created: other people's agents answer 404, and `/activate` only accepts the token holder's own signature. See [ENROLLMENT.md](ENROLLMENT.md).

Errors are always `{"error": "<plain-language message>"}` with a status code, so a client can show the message as it is.

| Status | Meaning |
| --- | --- |
| 400 | Something in the request is wrong (the message says what). |
| 401 | Missing or wrong token. |
| 403 | Not allowed: the signer is not an owner, the signature is wrong, a folder is outside the allowed roots, or the relay is not accepted or is on the deny list. |
| 404 | No such agent. |
| 409 | Conflict: the name already exists, the folder is another agent's, or the agent is already activated. |
| 413 | Request body over 256 KiB. |
| 500 | Internal error (the details are in the audit log, never in the response). |

## `GET /health`

No token. Returns `{"ok": true}`. For monitoring only.

## `GET /info`

Returns what a client needs to fill in its form, and proves the token works.

```json
{"name": "buzz-beacon-agent-plugin", "version": "0.2.0", "host_name": "my-server",
 "relay_url": "wss://relay.example", "allow_any_relay": false,
 "accepted_relays": ["wss://relay.example", "wss://second.example"],
 "harnesses": ["opencode", "codex", "claude"],
 "folder_roots": ["/home/you/projects"], "new_folder_root": "/home/you/projects",
 "new_folder_template": "/home/you/projects/<name>"}
```

`host_name` is where the agents run (config `host_name`, default the machine's host name). `relay_url` is the default community. `accepted_relays` is the default plus `extra_relays`; when `allow_any_relay` is `true` any other safe relay is accepted too.

## `GET /relays`

Informational: the default relay, `extra_relays` and every relay an agent already uses, each with its NIP-11 name (`null` if unknown; looked up over HTTPS and cached ten minutes). It is not a gate.

```json
{"allow_any_relay": false,
 "relays": [{"url": "wss://relay.example", "name": "My community", "default": true},
            {"url": "wss://second.example", "name": null, "default": false}]}
```

## `POST /provision`

Creates an agent: its key, launcher, system prompt, environment file and systemd drop-in. **It does not start the agent.** Returns `{"pubkey", "name", "workdir"}`.

Body fields (all optional except `name` and `harness`):

| Field | Type | Notes |
| --- | --- | --- |
| `name` | string | `[a-z][a-z0-9-]{1,30}`. The short name used for files and the systemd unit. Cannot be changed later. |
| `harness` | string | `opencode`, `codex` or `claude`. |
| `display_name` | string | 1 to 64 characters, no control characters. Shown to people; can be changed later. |
| `description` | string | Up to 280 characters. Published as the profile's "about". |
| `avatar_url` | string | `http` or `https` URL. |
| `system_prompt` | string | The agent's instructions, up to 64 KiB. |
| `model` | string | A model id. For OpenCode it is passed as `BUZZ_ACP_MODEL`; for Claude Code as `ANTHROPIC_MODEL`; for Codex as `-c model="..."`. |
| `effort_level` | string | Passed through as `BUZZ_ACP_EFFORT_LEVEL`. |
| `respond_to` | string | `owner-only` (default), `anyone` or `allowlist`. |
| `respond_to_allowlist` | array of hex pubkeys | Required when `respond_to` is `allowlist`. |
| `session_policy` | string | `channel` or `thread`. |
| `parallelism` | integer | 1 to 32. |
| `env_vars` | object | Extra environment for the agent, for example an API key. Names must match `[A-Z_][A-Z0-9_]*` and may not be `BUZZ_*`, `LD_*`, `DYLD_*`, `SYSTEMD_*`, `PATH`, `HOME`, `SHELL`, `USER` and a few more. Values: no newlines, up to 4096 characters. Maximum 64 variables. |
| `relay_url` | string | The community the agent registers on: `wss://host` or `wss://host:port`. Default: the config `relay_url`. Lower-cased and stored without a trailing slash. Stored with the agent, written to its env file as `BUZZ_RELAY_URL`, used for its profile and `--relay`, and **cannot be changed later** (`PUT` refuses it). Rules and error cases: [SECURITY.md](SECURITY.md#relay-rules). |
| `folder` | object | `{"mode": "new"}` (default) creates `<new_folder_root>/<name>`. `{"mode": "existing", "path": "/abs/path"}` uses a folder that already exists inside `folder_roots` and is not another agent's. |

Refused with a clear message: `name_pool`, `provider`, `agent_command`, `agent_args`, and any unknown field.

Every agent runs with `BUZZ_ACP_MULTIPLE_EVENT_HANDLING=queue`: one turn at a time, new mentions wait.

## `POST /activate`

Starts a provisioned agent after checking the owner's signature.

```json
{"pubkey": "<the agent's public key from /provision>",
 "auth": ["auth", "<owner pubkey hex>", "<conditions>", "<128 hex signature>"]}
```

`auth` is a NIP-OA authorisation tag ([NIP-OA](https://github.com/block/buzz/blob/main/docs/nips/NIP-OA.md)). The owner signs, with BIP-340 Schnorr, the SHA-256 of the text `nostr:agent-auth:<agent pubkey>:<conditions>`. The service checks that the signature verifies and that the signer is listed in `owners`. On success it writes the tag for the agent, enables and starts its systemd unit, and (if configured) publishes the agent's profile. Returns `{"ok": true, "name": "..."}`. Activating twice returns 409.

## `GET /agent/<pubkey>`

Returns the agent's configuration: `name`, `pubkey`, `owner`, `status` (`provisioned` or `active`), `folder`, `config`, and `env_vars` as `{"NAME": {"set": true}}`. **Secret values are never returned.**

## `PUT /agent/<pubkey>`

Changes an agent. Accepts the same fields as `/provision` except `name`, `harness`, `folder` and `owner`. For `env_vars`: send a value to replace it, leave a name out to keep it. If the agent is active it is restarted, and a change to `display_name`, `description` or `avatar_url` republishes its profile. Returns `{"ok": true, "restarted": true|false}`.

## `DELETE /agent/<pubkey>`

Stops the agent, removes its key, launcher, prompt, environment file, state and drop-in. **The agent's folder is kept.** Returns `{"ok": true, "folder_kept": "<path>"}`.

## Files the service writes

Under `base_dir` (default `~/buzz-beacon-agent-plugin`), all folders mode 700 and all secret files mode 600:

```
token                      the bearer token
audit.log                  one JSON line per action (including new_relay); variable NAMES only, never values
relays.deny                optional, one wss:// URL per line: relays that are always refused
agents/<name>.env          the agent's systemd EnvironmentFile (holds its key and secrets)
agents/<name>-launch       the launcher script
agents/prompts/<name>.md   the system prompt
agents/.state/<name>.json  the service's record of the agent (holds secret env values, mode 600)
secrets/<name>.key|.pub|.authtag
```

and, in the systemd user folder, `<unit>.d/override.conf` with the agent's `WorkingDirectory`.

## Public plugin files (no token)

Only when `public_origin` is set in the config; otherwise each answers 404 with a hint. Read-only `GET`, rate limited (60 requests a minute per client address, then 429), no secrets.

| Route | Returns |
| --- | --- |
| `/plugin/` | A small web page: what the plugin is, the address it calls, install steps and its SHA-256. |
| `/plugin/agent-host.json` | The single-file artifact Buzz Desktop installs from a URL (`{"manifest": ..., "code": ...}`). |
| `/plugin/manifest.json`, `/plugin/plugin.js` | The same plugin as the files `scripts/build_plugin.py` writes, byte for byte. |

## Connect (no token)

Only when the enrolment bot is set up; otherwise 404. Rate limited per client address. See [ENROLLMENT.md](ENROLLMENT.md).

| Route | Returns |
| --- | --- |
| `POST /enroll/start` | `{id, code, word, expires_in, host_name, bot: {name, pubkey, npub}}`. A one-time code, valid 10 minutes (10 starts per client per 10 minutes, 30 open codes in all; 429 beyond that). `id` is the secret the plugin polls with. |
| `GET /enroll/<id>` | `{status, expires_in, word?, token?}`. `status` is `waiting`, `pending_approval`, `connected`, `denied` or `expired`. On `connected` the personal `token` is included **once** (later polls say `delivered: true`). Each poll makes the host check the bot's direct messages once. 404 if the id is unknown or forgotten (the host restarted). |
