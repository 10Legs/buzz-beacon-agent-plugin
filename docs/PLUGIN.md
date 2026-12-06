# The Buzz Desktop plugin

The plugin adds a hosted agent type to Buzz Desktop. When you create an agent of that type, the app talks to your `agent_host.py` service, which then creates and runs the agent on your server. The plugin also adds a Settings card where you paste the service's token.

The source is in `plugin/`:

| File | What it is |
|------|------------|
| `plugin/manifest.template.json` | Plugin manifest. The build fills in the network origin and name. |
| `plugin/plugin.template.js` | Plugin code. The build fills in `__SERVER_ORIGIN__`, `__LABEL__` and `__PLUGIN_ID__`. |
| `scripts/build_plugin.py` | Builds the installable folder `plugin/dist/agent-host/`. |
| `tests/test_build_plugin.py`, `tests/plugin_smoke.mjs` | Tests for the build script, and a smoke test that runs the built plugin against a fake service (needs `node`). |

## Get it from the server

The simplest route: ask whoever runs the server for its link and open `<public_origin>/plugin/`. That page has an install link for Buzz Desktop, the address the plugin will call, and the SHA-256 Buzz checks. The server owner enables it with `public_origin` (and optionally `plugin_label`) in `config.json`; see the README.

```mermaid
sequenceDiagram
    participant You
    participant Svc as agent_host.py
    participant Buzz as Buzz Desktop
    You->>Svc: GET public_origin/plugin/ (no token)
    Svc-->>You: page with install link, URL, sha256, id
    You->>Buzz: open buzz://plugin-install/?url=...&sha256=...&id=...
    Buzz->>Svc: GET /plugin/agent-host.json
    Svc-->>Buzz: single JSON file {manifest, code}
    Buzz->>Buzz: check SHA-256 and manifest id, show network origin
    You->>Buzz: approve, then paste the token in the Settings card
```

What Desktop accepts from a URL: one HTTPS file (no query, at most 8 MiB) that is a JSON object `{manifest, code}` (what `buzzodz plugin pack` writes), installed only if its SHA-256 equals the pinned value and its manifest id equals the pinned id. A folder served as separate files does not install from a URL. Signatures are optional unless the Desktop is set to require them. The served file is built by `server/plugin_build.py`, the same code as `scripts/build_plugin.py`, so `/plugin/manifest.json` and `/plugin/plugin.js` equal that script's output byte for byte.

The rest of this page is the build-from-source path.

## Why you build it

Buzz Desktop only lets a plugin call HTTPS origins listed in its `manifest.json`, and it asks you to approve them when you install it. So the service's address can't be a setting you type in later. It has to be written into the manifest when you build the plugin.

## Build

You need Python 3 and the HTTPS address of your service from [Exposing the service over HTTPS](../README.md#exposing-the-service-over-https).

```sh
python3 scripts/build_plugin.py --origin https://agents.example.net:8443
# built plugin/dist/agent-host for https://agents.example.net:8443 (label 'Self-hosted', id tenlegs.agent-host)
python3 scripts/build_plugin.py --origin https://castitat.example.ts.net:8443
# ... (label 'Castitat', ...)
```

Options:

| Option | Default | Meaning |
|--------|---------|---------|
| `--origin` | (required) | The service's exact HTTPS origin: `https://host` or `https://host:port`, with no path and no trailing slash. |
| `--label` | from the origin, else `Self-hosted` | The name of the agent type in the app ("New agent → Harness → *label*"). The Settings card is called "*label* agents". Default: the origin's first host-name part, capitalised, when it looks like a machine name (`castitat.example.ts.net` gives `Castitat`); generic names (`agents`, `api`, `buzz`, ...), IP addresses and dotless names give `Self-hosted`. Where the agents really run is the service's `host_name`, which the Settings card shows. |
| `--id` | `tenlegs.agent-host` | The plugin id. Change it only to install two builds side by side, for example one for each of two servers. |
| `--out` | `plugin/dist/agent-host` | The output folder. |

`plugin/dist/` is git-ignored.

## Install

1. In Buzz Desktop open **Settings → Plugins → Manage plugins → Add**.
2. Click **Browse** and pick the `plugin/dist/agent-host` folder. Use Browse (see Desktop quirks below).
3. The review screen lists one network origin, the `--origin` you built with. Check it, then install.
4. Open the Settings card **Self-hosted agents** (or *your label* agents). Paste the token from the service's `token` file (`~/buzz-beacon-agent-plugin/token` with the default `base_dir`), then press **Save** and **Test connection**.
   - "Connected: token accepted. Runs on castitat (buzz-beacon-agent-plugin 0.2.0). Default community wss://…" means it worked. The card also shows "Agents run on: castitat".
   - "Failed: … HTTP 401" means the token is wrong.
   - "Can't reach the agent host at …" means the address isn't reachable from this computer. Check the proxy, or check that Tailscale is connected.
5. Create an agent: **Agents → New agent**, choose the harness named after your label, fill in the form, and create it. See [Using it](../README.md#using-it).

The token is stored only in this app's local storage on this device. It isn't synced, and it's never written to the plugin files. Every computer you create agents from needs the token pasted once.

## Rebuild for a new address, or after changing the source

1. Run `scripts/build_plugin.py` again with the new `--origin` (and the same `--label` and `--id`).
2. Add the rebuilt folder in **Manage plugins** again. Buzz matches plugin updates on `id`, so a build with the same id replaces the installed copy and keeps the saved token. If your Desktop version won't replace it, remove the old plugin first. You'll then have to paste the token again.
3. Approve the new origin on the review screen.

If you change `--id`, Buzz treats it as a different plugin. Remove the old one, and paste the token into the new one.

## What the form uses from the service

The plugin calls `GET /info` (it needs the token) and uses:

- `host_name`: shown in the Settings card and the create form ("Runs on ..."). Where the agents run.
- `relay_url`, `allow_any_relay`, `accepted_relays`: Desktop tells the plugin which community the agent is being created in; the plugin normalises it and sends it to `POST /provision` as `relay_url`, so the agent registers there. If the host reports `allow_any_relay: false` and the community is not in `accepted_relays`, the plugin stops before any request and says which communities the host accepts. A 0.1 service (no `allow_any_relay` in `/info`) can only serve its default community; the plugin says to upgrade it.
- `harnesses`: the harness choices.
- `new_folder_template` and `folder_roots`: the text for the folder options and their placeholder.
- `name`, `version` and `relay_url`: shown by **Test connection**.

An older service without `/info` (a 404) still works. The form then shows generic folder text and all three harnesses, it sends `relay_url` and lets the service accept or refuse it, and **Test connection** checks the token with `GET /agent/000…0`. A 404 from that means the token was accepted.

## What the plugin does at each step

| Desktop step | Service call |
|--------------|-------------|
| Create (provision) | `GET /info` (cached), then `POST /provision` with `relay_url` set to the community Desktop passes. If the app retries a create that already succeeded, the plugin reuses the agent this device provisioned and doesn't fail on the 409. |
| Create (activate) | `POST /activate` with the owner-signed authorisation from the app. A 409 is accepted if the agent is already active and owned by the signer. |
| Rename / new picture | `PUT /agent/<pubkey>` with `display_name` / `avatar_url`. The agent's name on the server never changes. |
| Instructions | `GET` / `PUT /agent/<pubkey>` (`system_prompt`). |
| Delete | `DELETE /agent/<pubkey>`. A 404 counts as already deleted. The agent's folder is kept on the server. |

## What has been tested

- **Live in Buzz Desktop 1.0.6** (macOS), against an earlier version of this service: install, the token card, creating an agent (provision and activate), and the agent coming online on the server.
- **Script-tested only:** rename (profile republish), editing instructions, and delete. These were driven by a script that stands in for Desktop, against the real service, and by `tests/plugin_smoke.mjs` against a fake one. They haven't been run from the Desktop UI yet.
- Other Desktop versions and platforms haven't been tried. The plugin uses the hosted agent type contract (`agents.register` with `remote.provision` / `activate` / `profile` / `instructions` / `remove`) that Desktop 1.0.6's built-in hosted types use.

## Desktop quirks

- **Add the plugin with Browse.** The tested installs on 1.0.6 all used **Add → Browse**. Dragging the folder in hasn't been tested.
- **The address is fixed at build time** (see [Why you build it](#why-you-build-it)). Moving the service to a new address means rebuilding and reinstalling.
- **A new agent is idle until it's in a channel.** Its log says "no channel subscriptions resolved — agent will sit idle". Add it to a channel and mention it. This is expected.
- **The app can retry a create step** after a timeout or an error it didn't see finish. The plugin handles both retries (see the table above), so a second press of Create doesn't make a second agent.
- **The token is per device** (local storage). Signing in on another computer doesn't bring it along.
