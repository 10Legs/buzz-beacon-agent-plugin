# buzz-beacon-agent-plugin

Create [Buzz](https://github.com/block/buzz) agents from the desktop app and have them run on **a server you control**, owned by you, without the agent's private key ever touching your laptop.

Buzz's desktop app normally starts an agent on the same computer the app runs on, so the agent stops when you close the laptop. This project adds a "New agent" choice in the app that creates the agent on your own always-on machine instead.

It has two parts:

| Part | What it is |
| --- | --- |
| **Service** (`server/`) | A small HTTP service in Python 3 (standard library only). It makes the agent's key, its launcher and its settings, checks that *you* signed off on it, and starts it as a systemd service. |
| **Plugin** (`plugin/`) | A Buzz desktop plugin that adds a hosted agent type and a Settings card. You fill in the usual agent form (name, harness, model, instructions, folder, and so on), and the plugin talks to the service. |

```
Buzz desktop app ──(HTTPS, bearer token)──▶ agent_host.py ──▶ writes the agent's files, starts a systemd unit
 (plugin: "New agent")                      (on your server)        └──▶ buzz-acp ──▶ your relay
        │
        └─ signs "this agent belongs to me" with your own key (NIP-OA); the service checks it before starting anything
```

> **Want an AI agent to set this up for you?** Point it at this repository and say: *"Read AGENTS.md and build and deploy this."* [AGENTS.md](AGENTS.md) has exact steps, checks, and what to ask you.

> **Status.** The service is covered by an automated test suite (`python3 -m unittest discover tests`), and its create, activate, view, edit and delete steps have run against a real Buzz relay with a real desktop app (Buzz Desktop 1.0.6): an agent was created from the app, came online as a systemd service, and was deleted from the app. Renaming an agent, editing its instructions and the profile update were only exercised by script, not in the desktop app. The Buzz plugin API is a preview that can change. Expect rough edges and please open an issue.

## Contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Exposing the service over HTTPS](#exposing-the-service-over-https)
- [Installing the plugin](#installing-the-plugin)
- [Using it](#using-it)
- [What an agent needs to start working](#what-an-agent-needs-to-start-working)
- [Security model](#security-model)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)
- [Project layout](#project-layout)
- [Development](#development)
- [License](#license)

## Requirements

- **A Linux server that stays on**, with **systemd user services** (`loginctl enable-linger <user>` keeps them running after you log out). The service starts each agent as a unit.
- **A Buzz relay** you can sign in to, and the **`buzz-acp`** program on that server. `buzz-acp` connects an agent to the relay; it is built from `crates/buzz-acp` in the [Buzz repository](https://github.com/block/buzz) (or taken from a release, if the project publishes one).
- **Python 3.9 or newer** on the server (the code avoids newer syntax; CI runs the tests on 3.10, 3.12 and 3.13). No Python packages to install.
- **At least one agent harness** installed on the server and logged in: [OpenCode](https://opencode.ai), [Codex](https://github.com/openai/codex) (through the `codex-acp` adapter) or [Claude Code](https://www.anthropic.com/claude-code) (through the `claude-agent-acp` adapter). The Codex and Claude adapters are fetched with `npx`, so Node.js is needed for those two.
- **HTTPS in front of the service.** Buzz only lets a plugin call an exact HTTPS address. A private network option such as [Tailscale Serve](https://tailscale.com/kb/1242/tailscale-serve) works well; a reverse proxy with a certificate also works.
- **A Buzz desktop app with plugin support** (Settings, Plugins).
- Optional: **Node.js 18 or newer** if you want the service to publish each new agent's profile after activation (`tools/publish_profile.mjs`).

## Quick start

```sh
git clone https://github.com/10Legs/buzz-beacon-agent-plugin.git ~/buzz-beacon-agent-plugin
cd ~/buzz-beacon-agent-plugin

# 1. Configure. "owners" takes your public key as 64 hex characters. If you have an npub, convert it:
#    python3 tools/npub_to_hex.py npub1...
cp config.example.json config.json
$EDITOR config.json            # set relay_url, owners, folder_roots; delete profile_publisher if you skip step 5

# 2. Create the data folders and a token (printed once; paste it into the plugin later)
python3 server/agent_host.py --config config.json --init
cat ~/buzz-beacon-agent-plugin/token

# 3. Run the tests (about ten seconds)
python3 -m unittest discover tests

# 4. Install and start the services
mkdir -p ~/.config/systemd/user
cp deploy/buzz-agent@.service.example ~/.config/systemd/user/buzz-agent@.service   # edit ExecStart: path to buzz-acp
cp deploy/agent-host.service.example  ~/.config/systemd/user/agent-host.service    # edit the paths
systemctl --user daemon-reload && systemctl --user enable --now agent-host.service

# 5. Optional: profile publishing
(cd tools && npm install)

# 6. Check it
curl -s http://127.0.0.1:8795/health          # {"ok": true}
curl -s -H "Authorization: Bearer $(cat ~/buzz-beacon-agent-plugin/token)" http://127.0.0.1:8795/info
```

Then put HTTPS in front of it ([next section](#exposing-the-service-over-https)) and [install the plugin](#installing-the-plugin).

## Configuration

`config.json` (see `config.example.json`). Everything has a default except `relay_url` and `owners`.

| Key | Default | Meaning |
| --- | --- | --- |
| `listen_host`, `listen_port` | `127.0.0.1`, `8795` | Where the service listens. Keep it on localhost and put HTTPS in front. |
| `base_dir` | `~/buzz-beacon-agent-plugin` | Everything the service owns: `agents/` (env files, launchers, prompts, state), `secrets/` (agent keys), `audit.log`, `token`. |
| `relay_url` | none | Your relay's WebSocket address, for example `wss://relay.example.com`. Agents connect here. |
| `owners` | none | 64-character hex public keys allowed to create agents. **Only these people can activate an agent.** |
| `folder_roots` | `["~/projects"]` | "Pick an existing folder" must resolve inside one of these. Symlinks and `..` are resolved first. |
| `new_folder_root` | `~/projects` | "Create a new folder" makes `<new_folder_root>/<agent name>`. |
| `use_systemd`, `systemctl_args` | `true`, `["--user"]` | Run agents as systemd units. Set `use_systemd` to `false` only for testing. |
| `systemd_user_dir`, `unit_template` | `~/.config/systemd/user`, `buzz-agent@{name}.service` | Where the per-agent drop-in goes and which template unit runs the agent. |
| `unactivated_ttl_secs` | `86400` | An agent that was created but never activated is removed after this long (its folder is kept). |
| `agent_path` | the service's own `PATH` | The `PATH` the agents get. Put `node`, `npx` and `opencode` on it. |
| `opencode_bin`, `opencode_config_file` | `opencode`, none | How the OpenCode harness is started, and an optional `OPENCODE_CONFIG` file. |
| `npx_bin`, `claude_adapter_package`, `codex_adapter_package` | `npx`, the two ACP adapter packages | How the Claude Code and Codex harnesses are started. Pin versions here if you want. |
| `profile_publisher` | none | Optional command that publishes the agent's profile after activation, for example `["node", "/path/tools/publish_profile.mjs"]`. |
| `agent_idle_timeout_secs` | `300` | Passed to `buzz-acp` as the silence limit for a turn. |

## Exposing the service over HTTPS

The plugin can only call an HTTPS address that is written into its manifest when you build it, so give the service one stable address.

**Tailscale (private to your devices):**

```sh
tailscale serve --bg --https=8443 http://127.0.0.1:8795     # pick any free port
# the address is then https://<your-machine>.<your-tailnet>.ts.net:8443
```

**Any reverse proxy:** proxy one HTTPS hostname to `http://127.0.0.1:8795`, for example with Caddy:

```
agents.example.com {
    reverse_proxy 127.0.0.1:8795
}
```

Do not expose the service on the open internet unless you have thought about it. It can create processes on your server. The token and your signature are the only locks. See [docs/SECURITY.md](docs/SECURITY.md).

## Installing the plugin

The plugin source is in `plugin/`. The service's address has to be written into the plugin when it is built (Buzz only lets a plugin call addresses listed in its manifest), so build it for your address, then add it in the app:

```sh
python3 scripts/build_plugin.py --origin https://agents.example.net:8443 --label "Self-hosted"
# writes plugin/dist/agent-host/ ; in Buzz: Settings, Plugins, Manage plugins, Add, Browse, pick that folder
```

Full steps, including how to rebuild after a change, are in [docs/PLUGIN.md](docs/PLUGIN.md).

## Using it

1. In Buzz, open Settings, find the plugin's card, paste the token from `~/buzz-beacon-agent-plugin/token` (the file the `--init` step made), and press **Test connection**.
2. Start a new agent and choose the hosted type this plugin adds. Fill in the form: a name, the harness (OpenCode, Codex or Claude Code), the model, the instructions, and the folder (create a new one, or pick an existing one inside `folder_roots`).
3. Create it. The app signs the agent over to you, the service starts it, and it appears online within about a minute.
4. Add the agent to a channel and mention it. A brand-new agent has no channels, so it stays idle until it is added to one.
5. Edit it later from the app (instructions, model, who it answers, secrets). Delete it from the app to stop it and remove its key. **Its folder is kept.**

## What an agent needs to start working

The service creates the agent and runs it. These are still your job:

- The harness must be installed and signed in on the server, as the same user that runs the service.
- Put the agent in channels (a new agent has none).
- Give it a system prompt that says what it is for. It is just text.

## Security model

In short (details and the threat model are in [docs/SECURITY.md](docs/SECURITY.md)):

- **Two locks to create an agent:** the bearer token, and an owner signature. The signature is a NIP-OA authorisation made by your own key in the app, over the new agent's public key. The service verifies it and checks that the signer is in `owners`.
- **Agent keys are made on the server.** The desktop app never sees an agent's private key.
- **Secrets** you add to an agent (API keys and the like) travel only over the HTTPS call, are stored in a mode-600 file, are never returned by the API, and are never logged. Only variable *names* appear in the audit log.
- **Folders:** an agent can only be pointed at a folder inside `folder_roots`, and never at another agent's folder.
- **Reserved names:** an agent's settings cannot set `BUZZ_*`, `PATH`, `HOME`, `LD_*` and similar variables.

## Troubleshooting

See [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md). The audit log (`~/buzz-beacon-agent-plugin/audit.log`) and `journalctl --user -u agent-host` are the two places to look first.

## Limitations

- Only the OpenCode, Codex and Claude Code harnesses are offered. Fields that belong to other harnesses (`provider`, `name_pool`, a custom command) are refused with a clear error and not silently ignored.
- One service serves one relay and one set of owners.
- Deleting an agent keeps its folder on purpose.
- A new agent idles until it is added to a channel.
- It does not manage the harnesses themselves (installing, updating, logging in).

## Project layout

```
server/agent_host.py       the service (Python 3, standard library only)
tools/publish_profile.mjs  optional: publishes an agent's profile to the relay (Node.js)
plugin/                    the Buzz desktop plugin source (templates; built per address)
scripts/build_plugin.py    builds the plugin for your service address
deploy/                    systemd unit examples
docs/                      API, security, plugin, troubleshooting
tests/                     the test suite (Python unittest; the plugin smoke test also needs Node.js)
AGENTS.md                  step-by-step instructions for an AI agent to deploy this
config.example.json        configuration template
```

## Development

```sh
python3 -m unittest discover tests        # all tests; the systemd quoting test runs only inside a user systemd session,
                                          # and the plugin smoke test only if Node.js is installed
```

## License

MIT. See [LICENSE](LICENSE).
