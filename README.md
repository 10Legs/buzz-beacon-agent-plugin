# buzz-beacon-agent-plugin

Create [Buzz](https://github.com/block/buzz) agents from the desktop app and have them run on **a server you control**, owned by you, without the agent's private key ever touching your laptop. The agent can register on **any community (relay) you are in**, not only the server's own.

Buzz's desktop app normally starts an agent on the same computer the app runs on, so the agent stops when you close the laptop. This project adds a "New agent" choice in the app that creates the agent on your own always-on machine instead.

It has two parts:

| Part | What it is |
| --- | --- |
| **Service** (`server/`) | A small HTTP service in Python 3 (standard library only). It makes the agent's key, its launcher and its settings, checks that *you* signed off on it, and starts it as a systemd service. |
| **Plugin** (`plugin/`) | A Buzz desktop plugin that adds a hosted agent type and a Settings card. You fill in the usual agent form (name, harness, model, instructions, folder, and so on), and the plugin talks to the service. |

> **Want an AI agent to set this up for you?** Point it at this repository and say: *"Read AGENTS.md and build and deploy this."* [AGENTS.md](AGENTS.md) has exact steps, checks, and what to ask you.

> **Status.** The service is covered by an automated test suite (`python3 -m unittest discover tests`), and its create, activate, view, edit and delete steps have run against a real Buzz relay with a real desktop app (Buzz Desktop 1.0.6): an agent was created from the app, came online as a systemd service, and was deleted from the app. Renaming an agent, editing its instructions and the profile update were only exercised by script, not in the desktop app. The Buzz plugin API is a preview that can change. Expect rough edges and please open an issue.

## Contents

- [What it does](#what-it-does)
- [Requirements](#requirements)
- [Install the service](#install-the-service)
- [Configuration](#configuration)
- [Exposing the service over HTTPS](#exposing-the-service-over-https)
- [Personal tokens: Connect](#personal-tokens-connect)
- [Build and install the plugin in Desktop](#build-and-install-the-plugin-in-desktop)
- [Create, edit and delete an agent](#create-edit-and-delete-an-agent)
- [Walkthrough: run on host A, register on community B](#walkthrough-run-on-host-a-register-on-community-b)
- [Replacing castitat-agentd / castitat setup](#replacing-castitat-agentd--castitat-setup)
- [Security model](#security-model)
- [Troubleshooting](#troubleshooting)
- [Upgrading](#upgrading)
- [Limitations](#limitations)
- [Project layout](#project-layout)
- [Development](#development)
- [License](#license)

## What it does

When you press **Create** on a hosted agent in Buzz Desktop, the plugin calls your service over HTTPS. The service makes a fresh key for the agent, writes its launcher, prompt and environment file, and (once you have signed the agent over to yourself) starts it as a systemd unit. The unit runs `buzz-acp`, which connects the agent to the **relay of the community you were creating it in**.

### How an agent gets created

```mermaid
flowchart LR
    subgraph laptop["Your computer"]
        desktop["Buzz Desktop<br/>New agent form"]
        plugin["This plugin<br/>token in local storage"]
        desktop --> plugin
    end
    subgraph host["Agent host - always-on server"]
        svc["agent_host.py<br/>127.0.0.1:8795"]
        files["agents/NAME.env<br/>NAME-launch<br/>secrets/NAME.key"]
        unit["systemd unit<br/>buzz-agent@NAME"]
        acp["buzz-acp + harness<br/>OpenCode, Codex or Claude Code"]
        svc -->|writes| files
        svc -->|enable and start| unit
        unit -->|reads env file| files
        unit --> acp
    end
    relay[("Community relay<br/>wss://community.example")]
    plugin -->|"HTTPS + bearer token<br/>POST /provision with relay_url"| svc
    plugin -->|"HTTPS<br/>POST /activate with owner signature"| svc
    acp -->|"BUZZ_RELAY_URL"| relay
    desktop -->|"owner record and profile"| relay
```

### Provision, activate, delete

```mermaid
sequenceDiagram
    autonumber
    actor You
    participant D as Buzz Desktop
    participant P as Plugin
    participant S as agent_host.py
    participant U as systemd
    participant R as Community relay

    You->>D: Create agent in community C
    D->>P: provision(name, community C, config)
    P->>S: POST /provision (relay_url = C)
    S->>S: validate fields, validate relay, make key
    S-->>P: agent pubkey (agent NOT started)
    P-->>D: pubkey
    D->>D: sign NIP-OA auth tag with your key over the agent pubkey
    D->>P: activate(pubkey, auth tag)
    P->>S: POST /activate
    S->>S: check signature (BIP-340) and that the signer is in owners
    alt signature bad or signer not an owner
        S-->>P: 403, agent stays stopped
    else ok
        S->>U: enable --now buzz-agent@name
        U->>R: agent connects (BUZZ_RELAY_URL = C)
        S->>R: publish the agent profile (optional)
        S-->>P: ok
    end
    You->>D: Delete agent
    D->>P: remove(pubkey)
    P->>S: DELETE /agent/pubkey
    S->>U: disable --now, remove files and key
    S-->>P: ok (folder kept)
```

The owner signature is made by your own key in the desktop app over the **new agent's public key**, so someone who only has the token cannot start an agent for you. The relay an agent connects to is chosen at `/provision` and is written into the agent's environment file; it cannot be changed afterwards.

### Where it runs and where it registers are two different things

```mermaid
flowchart TB
    subgraph hostA["Host A: castitat - runs the agent processes"]
        svcA["agent_host.py<br/>host_name = castitat"]
        a1["agent one"]
        a2["agent two"]
        svcA --- a1
        svcA --- a2
    end
    subgraph commA["Community A: the host's default relay"]
        relayA[("wss://castitat.example")]
    end
    subgraph commB["Community B: another relay you belong to"]
        relayB[("wss://harbor.example")]
    end
    a1 -->|registers on| relayA
    a2 -->|registers on| relayB
    you["You, in Buzz Desktop<br/>switch to the community, then New agent"] -.->|"community you are in = relay_url"| svcA
```

The agent **runs on** host A (the `host_name` the service reports, shown in the plugin's Settings card). It **registers on** whichever community you were in when you pressed Create. Nothing else to choose: the community you are in *is* the choice, so the owner record Desktop publishes and the relay the agent connects to cannot disagree.

Whether a host accepts a community is the host owner's decision: see `allow_any_relay` and `extra_relays` in [Configuration](#configuration).

## Requirements

- **A Linux server that stays on**, with **systemd user services** (`loginctl enable-linger <user>` keeps them running after you log out). The service starts each agent as a unit.
- **A Buzz relay** you can sign in to, and the **`buzz-acp`** program on that server. `buzz-acp` connects an agent to the relay; it is built from `crates/buzz-acp` in the [Buzz repository](https://github.com/block/buzz) (or taken from a release, if the project publishes one).
- **Python 3.9 or newer** on the server (the code avoids newer syntax; CI runs the tests on 3.10, 3.12 and 3.13). No Python packages to install.
- **At least one agent harness** installed on the server and logged in: [OpenCode](https://opencode.ai), [Codex](https://github.com/openai/codex) (through the `codex-acp` adapter) or [Claude Code](https://www.anthropic.com/claude-code) (through the `claude-agent-acp` adapter). The Codex and Claude adapters are fetched with `npx`, so Node.js is needed for those two.
- **HTTPS in front of the service.** Buzz only lets a plugin call an exact HTTPS address. A private network option such as [Tailscale Serve](https://tailscale.com/kb/1242/tailscale-serve) works well; a reverse proxy with a certificate also works.
- **A Buzz desktop app with plugin support** (Settings, Plugins).
- **DNS from the server** if you use other communities: a relay name must resolve when an agent is created (see [Security model](#security-model)).
- Optional: **Node.js 18 or newer** if you want the service to publish each new agent's profile after activation (`tools/publish_profile.mjs`).

## Install the service

1. Get the code and make a config.

   ```sh
   git clone https://github.com/10Legs/buzz-beacon-agent-plugin.git ~/buzz-beacon-agent-plugin
   cd ~/buzz-beacon-agent-plugin
   cp config.example.json config.json
   ```

2. Edit `config.json`. At minimum set `relay_url` (your default community) and `owners` (your public key as 64 hex characters; if you have an `npub`, run `python3 tools/npub_to_hex.py npub1...`). Set `host_name` to a friendly name for this machine. Delete `profile_publisher` if you skip step 7. Every key is explained in [Configuration](#configuration).

3. Create the data folders and a token. This prints only the token's **path**.

   ```sh
   python3 server/agent_host.py --config config.json --init
   ```

4. Run the tests (about ten seconds, no network).

   ```sh
   python3 -m unittest discover tests
   ```

5. Install the two systemd units, edit the paths in them, and start the service.

   ```sh
   mkdir -p ~/.config/systemd/user
   cp deploy/buzz-agent@.service.example ~/.config/systemd/user/buzz-agent@.service   # edit ExecStart: path to buzz-acp
   cp deploy/agent-host.service.example  ~/.config/systemd/user/agent-host.service    # edit the paths
   systemctl --user daemon-reload && systemctl --user enable --now agent-host.service
   ```

6. Check it.

   ```sh
   curl -s http://127.0.0.1:8795/health                                              # {"ok": true}
   curl -s -H "Authorization: Bearer $(cat ~/buzz-beacon-agent-plugin/token)" http://127.0.0.1:8795/info
   ```

   `/info` shows `host_name`, `relay_url`, `allow_any_relay` and `accepted_relays`.

7. Optional: profile publishing, so each new agent shows up with its name and picture. Keep `profile_publisher` in `config.json` and run `(cd tools && npm install)`.

Then [put HTTPS in front of it](#exposing-the-service-over-https) and [build and install the plugin](#build-and-install-the-plugin-in-desktop).

## Configuration

`config.json` (see `config.example.json`). Everything has a default except `relay_url` and `owners`.

| Key | Default | Meaning |
| --- | --- | --- |
| `listen_host`, `listen_port` | `127.0.0.1`, `8795` | Where the service listens. Keep it on localhost and put HTTPS in front. |
| `base_dir` | `~/buzz-beacon-agent-plugin` | Everything the service owns: `agents/` (env files, launchers, prompts, state), `secrets/` (agent keys), `audit.log`, `token`, `relays.deny`. |
| `token_file` | `<base_dir>/token` | Where the bearer token is read from (and created by `--init`). |
| `host_name` | this machine's host name | Where the agents **run**, as people should see it, for example `castitat`. Returned by `/info` and shown in the plugin's Settings card and create form. Display only. |
| `public_origin` | unset | The HTTPS address people reach this service at (`https://host[:port]`, no path). When set, the service serves its own Buzz Desktop plugin at `<public_origin>/plugin/`, built for that address. Unset: `/plugin/` answers 404. See [Get the plugin from the server](#get-the-plugin-from-the-server). |
| `plugin_label` | `host_name` | The agent type's name in Desktop for the served plugin. |
| `relay_url` | none (required) | The **default** community: a `wss://host[:port]` address. Agents created without a `relay_url` of their own connect here. |
| `allow_any_relay` | `false` | `false`: only `relay_url` and `extra_relays` can be used. `true`: any valid public `wss://` relay that passes the safety checks and is not on the deny list. |
| `extra_relays` | `[]` | More `wss://` relays to accept when `allow_any_relay` is `false`. They still go through the safety checks. |
| `relay_deny_file` | `<base_dir>/relays.deny` | Optional text file, one `wss://` URL per line (`#` starts a comment). Relays listed here are always refused, even the default. Read on every request, so edits apply at once. |
| `owners_file` | none | Optional text file of owner public keys, one 64-character hex key per line (`#` comments). Added to `owners`, and **re-read on every request**, so adding a line works without a restart. Bad lines are ignored. |
| `extra_relays_file` | none | Optional text file of `wss://` URLs, one per line, added to `extra_relays`. Re-read on every request. The default relay in it is ignored. |
| `state_dir` | `<base_dir>/agents/.state` | Where per-agent state files live. A relative path is inside `base_dir`. |
| `audit_log` | `<base_dir>/audit.log` | The audit log file. A relative path is inside `base_dir`. |
| `launcher_scan_glob` | none (off) | A glob relative to `<base_dir>/agents`, for example `*-launch`. Every matching launch script's `cd <dir>` line marks that folder as another agent's, so agents started by other means can never be handed out. Off by default. |
| `profile_publisher_cwd` | the service's own directory | Working directory for `profile_publisher` (where its `node_modules` are). |
| `owners` | none (required) | 64-character hex public keys allowed to create agents. **Only these people can activate an agent.** |
| `folder_roots` | `["~/projects"]` | "Pick an existing folder" must resolve inside one of these. Symlinks and `..` are resolved first. |
| `new_folder_root` | `~/projects` | "Create a new folder" makes `<new_folder_root>/<agent name>`. |
| `use_systemd`, `systemctl_args` | `true`, `["--user"]` | Run agents as systemd units. Set `use_systemd` to `false` only for testing. |
| `systemd_user_dir`, `unit_template` | `~/.config/systemd/user`, `buzz-agent@{name}.service` | Where the per-agent drop-in goes and which template unit runs the agent. |
| `unactivated_ttl_secs` | `86400` | An agent that was created but never activated is removed after this long (its folder is kept). |
| `agent_path` | the service's own `PATH` | The `PATH` the agents get. Put `node`, `npx` and `opencode` on it. |
| `opencode_bin`, `opencode_config_file` | `opencode`, none | How the OpenCode harness is started, and an optional `OPENCODE_CONFIG` file. |
| `npx_bin`, `claude_adapter_package`, `codex_adapter_package` | `npx`, the two ACP adapter packages | How the Claude Code and Codex harnesses are started. Pin versions here if you want. |
| `profile_publisher` | none | Optional command that publishes the agent's profile after activation, for example `["node", "/path/tools/publish_profile.mjs"]`. It is given `--relay <the agent's relay>`. |
| `agent_idle_timeout_secs` | `300` | Passed to `buzz-acp` as the silence limit for a turn. |

The relay checks, the deny list and the `new_relay` audit line are described under [Security model](#security-model). `GET /relays` lists the default relay, `extra_relays` and every relay an agent is already using, with each relay's NIP-11 name (cached ten minutes). It is informational only.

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

Check it from the computer that runs the app: `curl -s https://<address>/health` should print `{"ok": true}`.

Do not expose the service on the open internet unless you have thought about it. It can create processes on your server. The token and your signature are the only locks. See [docs/SECURITY.md](docs/SECURITY.md).

## Get the plugin from the server

The simplest way to get the plugin: ask whoever runs the server for its address, and open `<public_origin>/plugin/` in a browser (for example `https://agents.example.com/plugin/`). The page says what the plugin is, which address it will call, and has an install link for Buzz Desktop. Then press **Connect** in the plugin's Settings card (or paste a token if you were given one). Nothing on that page is secret, and it never contains a token.

The person running the server turns this on by setting `public_origin` in `config.json` to the HTTPS address the service is reachable at.

```mermaid
flowchart LR
    A[Server owner sets public_origin] --> B[Service serves /plugin/]
    B --> C[You open public_origin/plugin/]
    C --> D[Install link opens Buzz Desktop]
    D --> E[Buzz fetches agent-host.json and checks its SHA-256]
    E --> F[You approve the one network origin]
    F --> G[Press Connect in the plugin's Settings card]
```

Buzz Desktop installs a plugin from a URL as one JSON file, pinned by its SHA-256 and plugin id; the service builds that file from the same templates and code as `scripts/build_plugin.py` (`server/plugin_build.py`), so the two give identical `manifest.json` and `plugin.js`. The public routes are read-only and rate limited: `/plugin/`, `/plugin/agent-host.json`, `/plugin/manifest.json`, `/plugin/plugin.js`. The hash changes whenever the plugin or its settings change, so use the link from the page.

## Personal tokens: Connect

Instead of one shared token, each person can get **their own token** without copying anything: in the plugin's Settings card they press **Connect**, it shows a short code, they send that code in a Buzz direct message to the host's bot, and the plugin receives a personal token by itself. Buzz signs every message, so the bot knows who is asking. The admin keeps a guest list (`--add-user`, `--list-users`, `--revoke-user`), or approves newcomers by replying to the bot. A person with a personal token sees and edits only their own agents. There is no background process: the bot's inbox is read only while someone is connecting. Setup and details: [docs/ENROLLMENT.md](docs/ENROLLMENT.md).

If you would rather build the plugin yourself, or the server does not publish it:

## Build and install the plugin in Desktop

The service's address has to be written into the plugin when it is built (Buzz only lets a plugin call addresses listed in its manifest), so build it for your address, then add it in the app:

```sh
python3 scripts/build_plugin.py --origin https://agents.example.net:8443 --label "Castitat"
# writes plugin/dist/agent-host/
```

`--label` names the agent type in the app ("New agent, Harness, *label*") and the Settings card ("*label* agents"). If you leave it out, the label is taken from the first part of the origin's host name when that looks like a machine name (`https://castitat.example.ts.net` gives `Castitat`), otherwise `Self-hosted`.

In Buzz: **Settings, Plugins, Manage plugins, Add, Browse**, pick `plugin/dist/agent-host`, check that the review screen lists exactly one network origin (yours) and install. Then open the Settings card, paste the token, press **Save** and **Test connection**. A good answer reads like *Connected: token accepted. Runs on castitat (buzz-beacon-agent-plugin 0.2.0). Default community wss://… .*

Full steps, including rebuilding after a change, are in [docs/PLUGIN.md](docs/PLUGIN.md).

## Create, edit and delete an agent

1. In Buzz, switch to the **community** the agent should join.
2. **Agents, New agent**, choose the harness named after your label. The form says *Runs on `<host_name>`*. Fill in a name, the harness (OpenCode, Codex or Claude Code), the model, the instructions and the folder (create a new one, or pick an existing one inside `folder_roots`).
3. **Create.** The plugin provisions the agent, the app signs it over to you, the service starts it, and it appears online within about a minute.
4. **Add the agent to a channel and mention it.** A brand-new agent has no channels, so it stays idle until it is added to one.
5. **Edit** later from the app: instructions, model, who it answers, secrets. An active agent is restarted. The community cannot be changed.
6. **Delete** from the app to stop it and remove its key. **Its folder is kept.**

What is still your job: the harness must be installed and signed in on the server as the user that runs the service; agents need channels; and a system prompt is only text that says what the agent is for.

## Walkthrough: run on host A, register on community B

Example: a server called `castitat` runs the service. Its own community is `wss://castitat.example` and you also belong to a second community, `wss://harbor.example`, and want an agent there that runs on `castitat`.

1. **Configure the host.** In `config.json` on `castitat`:

   ```json
   {
     "host_name": "castitat",
     "relay_url": "wss://castitat.example",
     "allow_any_relay": false,
     "extra_relays": ["wss://harbor.example"],
     "owners": ["<your 64-character hex public key>"]
   }
   ```

   `extra_relays` is the careful choice: only the listed communities work. If you would rather accept any community you belong to, set `"allow_any_relay": true` and leave `extra_relays` empty; `relays.deny` can then block individual relays.
2. Restart: `systemctl --user restart agent-host.service`. Check `curl -s -H "Authorization: Bearer $(cat ~/buzz-beacon-agent-plugin/token)" http://127.0.0.1:8795/info` lists `wss://harbor.example` in `accepted_relays`.
3. **Build the plugin once** for the host (`python3 scripts/build_plugin.py --origin https://castitat.<tailnet>.ts.net:8443 --label Castitat`) and install it. The plugin is **not** tied to a community; one install serves all of them.
4. In Desktop, **switch to the Harbor community**, then **Agents, New agent, Harness, Castitat**. Create it.
5. Behind the scenes the plugin sends `relay_url: "wss://harbor.example"` (the community you are in). The service validates it, writes `BUZZ_RELAY_URL=wss://harbor.example` to the agent's env file, starts the unit, and publishes the profile on `harbor.example`. The first time that relay is used, the audit log gets a `new_relay` line.
6. Confirm: `grep new_relay ~/buzz-beacon-agent-plugin/audit.log`, `grep BUZZ_RELAY_URL ~/buzz-beacon-agent-plugin/agents/<name>.env`, and `systemctl --user status buzz-agent@<name>`. The agent is online in Harbor, running on `castitat`.

If you create the agent in a community the host does not accept, the plugin says so before sending anything: *castitat is not set up for wss://… It accepts: …*

The relay itself still decides whether the agent is admitted: the owner attestation Desktop publishes only works if you are a member of that community.

## Replacing castitat-agentd / castitat setup

`deploy/castitat.config.example.json` is a config that makes `agent_host.py` a drop-in for the single-file `castitat-agentd` daemon it grew from: same port (8795), same files, same unit names, same agents. Copy it, replace `YOU` and the relay address, and compare with the old daemon's behaviour first.

| castitat-agentd | agent_host.py config |
| --- | --- |
| `AGENTD_HOME` (`~/buzz`) | `base_dir: "~/buzz"` (`agents/`, `secrets/`, `agents/prompts` are the same) |
| `AGENTD_PORT` | `listen_port` |
| `secrets/agentd.token` | `token_file` |
| `secrets/agentd.owners` | `owners_file` (re-read per request, like the daemon) |
| `secrets/agentd.relays` | `extra_relays_file`; the daemon accepts any relay, so also `allow_any_relay: true` |
| `secrets/agentd.relays.deny` | `relay_deny_file` |
| `agents/.agentd`, `agentd-audit.log` | `state_dir`, `audit_log` |
| `AGENTD_ROOTS` | `folder_roots` (first entry is where the daemon creates new folders: `new_folder_root`) |
| it also refuses folders named in `agents/*-launch` | `launcher_scan_glob: "*-launch"` |
| hard-coded PATH, adapter versions, opencode paths | `agent_path`, `claude_adapter_package` / `codex_adapter_package` (pin with `@version`), `opencode_bin`, `opencode_config_file` |
| `publish-profile.mjs` run from `bin/` | `profile_publisher` and `profile_publisher_cwd` |
| `AGENTD_NO_SYSTEMD=1` | `use_systemd: false` |

Agent state files written by the daemon are read as they are: the relay is in `config.relay_url`, secrets in `secret_env`, and agents without a stored relay use `relay_url`.

Cut-over, without losing an agent:

1. Build a config from the example and start `agent_host.py` on a spare port with the same `base_dir`; check `/info` and `GET /agent/<pubkey>` for an existing agent.
2. Stop the old daemon, set the new service's `listen_port` to 8795 (or point `tailscale serve` at the new port) and start it. The plugin needs no change: rebuild it only if you want the new host-name display.
3. To go back, stop the new service and start the old daemon; the files are the same.

Differences that remain: the daemon derives public keys with `bin/pubkey_hex` and the service does it in Python; the daemon's launchers and the service's are generated from the same fields but the service quotes the binaries (`exec 'npx' ...`); the service adds `GET /info` and per-relay validation messages; the daemon's `PATH` is a fixed string where the service uses `agent_path`.

## Security model

In short (details and the threat model are in [docs/SECURITY.md](docs/SECURITY.md)):

- **Two locks to create an agent:** a token (the shared admin token, or a personal token from Connect), and an owner signature. The signature is a NIP-OA authorisation made by your own key in the app, over the new agent's public key. The service verifies it and checks that the signer is in `owners`. The tag does not name a relay, so `owners` is host-wide; membership of a community is enforced by that community's relay.
- **Agent keys are made on the server.** The desktop app never sees an agent's private key.
- **Secrets** you add to an agent (API keys and the like) travel only over the HTTPS call, are stored in a mode-600 file, are never returned by the API, and are never logged. Only variable *names* appear in the audit log.
- **Folders:** an agent can only be pointed at a folder inside `folder_roots`, and never at another agent's folder.
- **Reserved names:** an agent's settings cannot set `BUZZ_*`, `PATH`, `HOME`, `LD_*` and similar variables.
- **Relays.** A relay given to `/provision` is accepted only if all of this holds:
  - it is a string of the exact form `wss://host` or `wss://host:port`, lower-cased with no trailing slash (anything else is rejected, never repaired): no `ws://` or `https://`, no path, query, fragment or `user:pass@`, no spaces or line breaks;
  - the host is a **name**, not an IP address in any form (`203.0.113.7`, `[::1]`, `2130706433`), and not `localhost`, `*.localhost`, `*.local`, `*.internal` or `*.lan`;
  - the name resolves, and **none** of its addresses is loopback, link-local, multicast or unspecified (so a public name cannot point the agent back at the server or its LAN);
  - it is not on the deny list;
  - it is the default relay, or one of `extra_relays`, or `allow_any_relay` is `true`.
- **Immutable relay.** The relay is stored with the agent and written to its env file; `PUT` refuses `relay_url`, and later config changes do not move existing agents.
- **Audit.** The first agent created for a relay this host has not used before writes a `new_relay` line to `audit.log`; every `provision` line records the relay.

## Troubleshooting

See [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md). The audit log (`~/buzz-beacon-agent-plugin/audit.log`) and `journalctl --user -u agent-host` are the two places to look first. Common relay messages:

| Message | Meaning |
| --- | --- |
| `<host> is not set up for wss://… It accepts: …` (from the plugin) | The host has `allow_any_relay: false` and that community is not in `relay_url` or `extra_relays`. |
| `… is not accepted by this host` (403) | Same, from the service. |
| `… is blocked on this host` (403) | The relay is in `relays.deny`. |
| `… does not resolve` (400) | The server cannot look the name up. Check the address and the server's DNS. |
| `… resolves to a local address` (400) | The name points at loopback or link-local space; refused on purpose. |
| `This agent host is an older version that only serves …` | The service is 0.1.x; upgrade it. |

## Upgrading

Pull the new code, run the tests, `systemctl --user restart agent-host.service`, then **rebuild and re-add the plugin** (same `--origin`, `--label` and `--id`, so the saved token is kept).

From 0.1.x to 0.2.0:

- New optional config keys: `host_name`, `allow_any_relay` (default `false`), `extra_relays`, `relay_deny_file`. Existing configs keep working and behave as before: only `relay_url` is accepted.
- Existing agents have no relay stored; they keep using the config's `relay_url`. New agents store theirs.
- `/info` gained `host_name`, `allow_any_relay` and `accepted_relays`; `GET /relays` is new; `POST /provision` accepts `relay_url`.
- The plugin no longer refuses other communities on its own. An old plugin build against a 0.2 service still works for the default community only.

## Limitations

- Only the OpenCode, Codex and Claude Code harnesses are offered. Fields that belong to other harnesses (`provider`, `name_pool`, a custom command) are refused with a clear error and not silently ignored.
- One service has one set of owners, for all the communities it accepts.
- An agent's relay cannot be changed; delete it and create a new one.
- Deleting an agent keeps its folder on purpose.
- A new agent idles until it is added to a channel.
- It does not manage the harnesses themselves (installing, updating, logging in).

## Project layout

```
server/agent_host.py       the service (Python 3, standard library only)
server/plugin_build.py     builds the plugin from the templates (used by the script and by the service's /plugin/ routes)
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

The tests use no network: DNS and relay-name lookups are replaced by fakes.

## License

MIT. See [LICENSE](LICENSE).
