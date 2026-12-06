# Troubleshooting

First look in two places:

```sh
journalctl --user -u agent-host --since "1 hour ago"        # the service
tail -n 30 ~/buzz-beacon-agent-plugin/audit.log                      # what it did (provision, activate, edit, delete, profile)
```

For an individual agent (its short name is `<name>`):

```sh
systemctl --user status buzz-agent@<name>
journalctl --user -u buzz-agent@<name> --since "1 hour ago"
```

| Symptom | Likely cause and fix |
| --- | --- |
| Plugin says it cannot reach the service | The plugin only calls the exact HTTPS address in its manifest. Rebuild it with the right address (docs/PLUGIN.md). Check `curl https://<address>/health` from the computer that runs the app. If you use Tailscale, is the computer connected? |
| "Test connection" says the token was rejected (401) | Paste the whole token file's contents, with no spaces. The token is created by `--init` in `~/buzz-beacon-agent-plugin/token`. If you ran `--init` again it kept the old one. |
| Create fails with "owner not allowed to create agents here" (403) | The key signing in the desktop app is not in `owners` in `config.json`. Add its 64-character hex public key (`python3 tools/npub_to_hex.py npub1...`) and restart `agent-host`. |
| Create fails with "auth signature does not verify" (403) | The signature does not match this agent's key. Usually a stale create attempt: delete the half-created agent in the app and try again. |
| Plugin says "<host> is not set up for wss://... It accepts: ..." | The host has `allow_any_relay: false` and that community is not its `relay_url` or in `extra_relays`. Add it to `extra_relays` (or set `allow_any_relay` to `true`) in `config.json` and restart `agent-host`. |
| Create fails with "... is not accepted by this host" (403) | Same rule, from the service (an old plugin build skips the plugin-side message). |
| Create fails with "... is blocked on this host" (403) | The relay is in the deny file (`<base_dir>/relays.deny` by default). Remove the line; it is read on every request. |
| Create fails with "... does not resolve" or "... resolves to a local address" (400) | The relay name must resolve from the server, and not to loopback or link-local addresses. Check the address, the server's DNS, `/etc/hosts`. |
| Create fails with "relay_url must look like wss://host ..." (400) | Only `wss://host[:port]` is accepted: no IP address, path, credentials, `ws://` or local name. |
| The agent connected to the wrong relay | `grep BUZZ_RELAY_URL <base_dir>/agents/<name>.env`. The relay is fixed when the agent is created; delete and recreate it in the right community. |
| "This agent host is an older version that only serves ..." | The service is 0.1.x. Upgrade it (README, Upgrading). |
| The Settings card does not say where the agent runs | The service is older than 0.2 or `host_name` is unset; set `host_name` in `config.json`. |
| Create fails with "folder must be inside ..." (403) | The existing folder you picked is outside `folder_roots`, or a symlink leads outside. Add the parent folder to `folder_roots` or pick another. |
| "folder is already another agent's working directory" (409) | Each agent needs its own folder. Pick a new one. |
| "an agent with that name already exists" (409) | Pick another name, or delete the old agent first. |
| The agent was created but never shows online | `systemctl --user status buzz-agent@<name>`. Common causes: `ExecStart` in `buzz-agent@.service` points to the wrong `buzz-acp` path; the harness is not installed or not signed in for the service's user; `agent_path` in `config.json` lacks `node`, `npx` or `opencode`. |
| The agent is online but nothing happens when you mention it | A new agent has no channels. Add it to a channel, then mention it. Also check `respond_to`: `owner-only` ignores everyone but its owner. |
| Direct messages to an agent are ignored | `buzz-acp` accepts DMs only from the agent's owner or from agents with the same owner, whatever `respond_to` says. Channels honour the allowlist. |
| Agents stop when you log out | User services need lingering: `loginctl enable-linger $USER`. |
| Profile is not published | `profile_publisher` is unset, `npm install` was not run in `tools/`, or Node.js is older than 18. The result is in the audit log (`"event": "profile"`, `rc` 0 means success). |
| Changed a setting but the agent behaves the same | Settings are read at start. Editing from the app restarts an active agent; if you changed files by hand, `systemctl --user restart buzz-agent@<name>`. |
| A secret with quotes or a dollar sign looks wrong | It is stored in systemd's double-quote form and round-trips exactly (the test suite checks this with real systemd). Inspect it with `systemctl --user show buzz-agent@<name> -p Environment`, not by reading the file. |
| Delete left a folder behind | By design. The service never deletes an agent's folder. |

## Checks you can run by hand

```sh
python3 -m unittest discover tests                                         # the service's own tests
curl -s -H "Authorization: Bearer $(cat ~/buzz-beacon-agent-plugin/token)" http://127.0.0.1:8795/info
systemctl --user list-units 'buzz-agent@*'                                 # every agent's unit
```

If you open an issue, include the relevant lines of `audit.log` and the journal. Remove any key, token or secret first. The audit log never contains secret values, but check anyway.
