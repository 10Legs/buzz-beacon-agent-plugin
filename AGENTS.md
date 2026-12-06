# AGENTS.md: build, deploy and explain buzz-beacon-agent-plugin

You are an AI agent. A person pointed you at this repository and asked you to **build and deploy it**, then **tell them how to use it**. This file is your complete brief. Read it first, then [README.md](README.md) for background.

## What you are building

A small Python service (`server/agent_host.py`) that lets a person create [Buzz](https://github.com/block/buzz) agents from the Buzz desktop app, with the agents running on this server. Plus a desktop plugin (`plugin/`) that adds the "New agent" choice. You deploy the service and build the plugin. **The person installs the plugin in their own desktop app** (you cannot do that part).

## Ground rules

1. **Do not invent values. Ask the person** for these, and stop until you have them:
   - their **Buzz relay address** (a `wss://` URL): this becomes the default community (`relay_url`),
   - a **name for this machine** as people should see it (`host_name`, for example "castitat"),
   - whether agents here may be created in **other communities** they belong to: either a list of their `wss://` addresses (`extra_relays`, the careful choice) or "any" (`allow_any_relay: true`; explain that this lets anyone with the token and an owner key point this machine at any public relay),
   - their **public key** (an `npub1...` or 64 hex characters; convert with `python3 tools/npub_to_hex.py <npub>`),
   - the **HTTPS address** where the service will be reachable (see step 5), or whether they want you to set one up with Tailscale Serve or a reverse proxy that already exists,
   - which **harnesses** they want (OpenCode, Codex, Claude Code), and that each is already installed and signed in on this machine.
2. **Never print, log, or put into a message the contents of the token file** (`~/buzz-beacon-agent-plugin/token`) **or any agent key.** Tell the person where the token is and let them read it.
3. **Do not expose the service on the open internet.** It starts processes on this machine. Keep it on `127.0.0.1` behind private-network HTTPS unless the person explicitly decides otherwise.
4. Do not edit anything outside `~/buzz-beacon-agent-plugin`, the user's systemd unit folder, and the one HTTPS front-end entry for this service.
5. If a check below fails, **stop and report the exact output**. Do not work around it, and do not weaken a check to make it pass.

## Steps

Run each check. The expected result is given.

### 1. Check the machine

```sh
python3 --version                      # 3.9 or newer
systemctl --user is-system-running     # "running" or "degraded" (a user session exists)
loginctl show-user "$USER" -p Linger   # Linger=yes keeps user services alive after logout; if "no", ask before running: loginctl enable-linger "$USER"
command -v buzz-acp                    # the Buzz agent runner; if missing, tell the person it must be built from https://github.com/block/buzz (crates/buzz-acp) or installed from a release
command -v opencode npx                # at least the harness the person chose; npx (Node.js) is needed for Claude Code and Codex
```

### 2. Configure

```sh
git clone https://github.com/10Legs/buzz-beacon-agent-plugin.git ~/buzz-beacon-agent-plugin     # skip if you are already in a checkout
cd ~/buzz-beacon-agent-plugin
cp config.example.json config.json
```

Edit `config.json`: set `relay_url`, `host_name`, `allow_any_relay` / `extra_relays` as the person decided, put the person's hex public key in `owners`, set `folder_roots` and `new_folder_root` to where they want agent folders. Remove `profile_publisher` unless you also do step 6. Then:

```sh
python3 server/agent_host.py --config config.json --init      # creates folders and the token; prints only the token's PATH
```

### 3. Test

```sh
python3 -m unittest discover tests        # expect: OK. This needs no network and touches nothing outside a temp folder.
```

### 4. Run it as a service

```sh
mkdir -p ~/.config/systemd/user
cp deploy/buzz-agent@.service.example ~/.config/systemd/user/buzz-agent@.service
cp deploy/agent-host.service.example  ~/.config/systemd/user/agent-host.service
```

Edit both copies: in `buzz-agent@.service` set `ExecStart` to the real path of `buzz-acp` (`command -v buzz-acp`) and make `EnvironmentFile` match `base_dir`; in `agent-host.service` fix the two paths. Then:

```sh
systemctl --user daemon-reload
systemctl --user enable --now agent-host.service
systemctl --user is-active agent-host.service                                  # active
curl -s http://127.0.0.1:8795/health                                           # {"ok": true}
curl -s -H "Authorization: Bearer $(cat ~/buzz-beacon-agent-plugin/token)" \
     http://127.0.0.1:8795/info | python3 -m json.tool                         # shows host_name, relay_url, allow_any_relay, accepted_relays, harnesses, folder_roots
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8795/info            # 401 without the token
```

Do not paste the output of the `/info` call that used the token into a message unless it is what the person asked for; it contains no secrets, but the habit matters.

### 5. Put HTTPS in front of it

Follow "Exposing the service over HTTPS" in the README with the address the person chose. Verify from this machine:

```sh
curl -s https://<their-address>/health                     # {"ok": true}
```

### 6. Optional: profile publishing

Only if the person wants each new agent's profile published automatically:

```sh
(cd tools && npm install)
```

and keep `profile_publisher` in `config.json` pointing at `tools/publish_profile.mjs`, then `systemctl --user restart agent-host.service`.

### 6b. Optional: personal tokens (Connect)

Only if the person wants each user to have their own token without copying a secret, and the `buzz` CLI is on this machine. Follow [docs/ENROLLMENT.md](docs/ENROLLMENT.md): `--enroller-init`, then `--enroller-mint` (the person's owner key must come from **them**, on stdin; never ask for it in a message and never log it), `--enroller-profile`, `--enroller-check`, then enable `enroller` in `config.json` and restart. Add people with `--add-user`.

### 7. Build the plugin

Follow [docs/PLUGIN.md](docs/PLUGIN.md): run `python3 scripts/build_plugin.py --origin https://<address-from-step-5>` (the label defaults to the machine name taken from the address, for example `castitat.example.ts.net` gives "Castitat", else "Self-hosted"; add `--label "Name"` to choose one). It writes `plugin/dist/agent-host/`. Give the person that folder's path and, if their desktop is another computer, how to copy it (for example `scp -r`). Tell them to add it with **Settings, Plugins, Manage plugins, Add, Browse**.

### 8. Prove it works end to end, without the app

You can exercise the whole lifecycle with the test suite (step 3). You cannot create a real agent without the person's signature, so **do not try to fake an activation**. The first real activation happens from their desktop app.

## What to tell the person when you are done

Give them exactly this, filled in:

1. **What is running:** the service `agent-host.service` on this machine, listening on `127.0.0.1:8795`, reachable at `https://<address>`. Its data is in `~/buzz-beacon-agent-plugin`; the activity log is `~/buzz-beacon-agent-plugin/audit.log`; the token is the file `~/buzz-beacon-agent-plugin/token` (tell them to `cat` it themselves, you did not print it).
2. **Install the plugin** (Settings, Plugins, add the folder you built), approve the one network address it asks for, open its Settings card, paste the token, press **Test connection**. Expect "Connected".
3. **Create an agent:** switch to the community the agent should join, then New agent, choose the hosted type this plugin adds, fill in the form, **Create**. The agent runs on this machine (`host_name`) and registers on the community they were in. It should be online within about a minute. Then **add it to a channel and mention it**: a new agent has no channels and idles until it has one.
4. **Edit or delete** from the app. Delete stops the agent and removes its key; **its folder is kept**.
5. **Where to look if it fails:** `journalctl --user -u agent-host` and `~/buzz-beacon-agent-plugin/audit.log`; see [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).
6. **What is not covered:** installing or logging in the harnesses, and putting agents in channels; those are theirs.

## Things you must not do

- Do not add your own signature or key as an owner, and do not edit `owners` beyond what the person told you.
- Do not set `allow_any_relay` to `true`, add to `extra_relays`, or edit the relay deny file unless the person asked for exactly that. Never weaken the relay checks in `agent_host.py`.
- Do not disable the token, loosen `folder_roots`, or change the reserved-name list in `agent_host.py` to get something working. Report instead.
- Do not run the service as root.
