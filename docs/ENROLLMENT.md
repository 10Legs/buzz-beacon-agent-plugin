# Personal tokens and Connect

Without this, everyone who uses the host shares one token that has to be copied around. With it, each person gets **their own token**, tied to their Buzz key, and nobody copies a secret. The shared token still works until you retire it.

## What a person does

1. Install the plugin from `<public_origin>/plugin/`.
2. In Buzz Desktop open Settings, find the plugin's card, press **Connect**.
3. It shows a short code (for example `7KQ-4XM`) and the bot's name. In Buzz, send that bot a direct message containing the code. You can close Settings to do this; the plugin remembers the open code on this device, and reopening Settings carries on waiting (until the code expires, 10 minutes).
4. The bot replies with a **confirmation word**. The plugin shows the same word. If it matches, press "Yes, it matches: save". Done.

The person must be on the guest list (below). If they are not, the bot tells them it has asked the admin, and DMs the admin `approve CODE` / `deny CODE` instructions; the plugin keeps waiting and finishes when the admin replies.

## Why this is safe to trust

- Every Buzz message is signed by its sender, and the host checks the event id and the signature itself. The sender key is therefore proof of who is asking, and it comes from Buzz, not from anything typed.
- A code is single use, valid for 10 minutes, and belongs to the first person who sends it.
- Tokens are stored only as SHA-256 hashes (in `<base_dir>/users.json`, mode 600). The plain token exists in memory until the plugin has fetched it once.
- With a personal token a person sees, edits and deletes **only the agents they created**, and can only activate agents with their own signature. The audit log records who did what (`by`).
- Revoking someone kills their tokens at once and does not touch anyone else.
- The host's `/enroll/` routes are public by design (the person has no token yet), so they are rate limited, capped at 30 open codes, and do nothing unless a signed DM from an allowed key arrives.

**Residual risk:** someone could talk a person into sending *the attacker's* code to the bot. The confirmation word helps only if the person has their own Connect screen open to compare. Treat an unexpected "please DM this code" like an unexpected password reset.

## How it runs (nothing in the background)

There is no loop. While a code is open, each "done yet?" request from the plugin makes the host do one quick check of the bot's direct messages (a few `buzz` CLI calls, at most one at a time and at most every 2 seconds), then stop. When nobody is connecting, nothing runs. If the relay is down, only that attempt waits; pressing Connect again retries. Open codes live in memory, so a restart just means people press Connect again.

## Set it up (admin, once)

Needs the `buzz` command line tool on the host (the same one the agents use) and an owner key that is a member of the relay.

```sh
cd ~/buzz-beacon-agent-plugin
# 1. make the bot's key
python3 server/agent_host.py --config config.json --enroller-init
# 2. admit it to the relay: sign its auth tag with an owner key (hex or nsec on stdin, never in the arguments)
read -rs OWNER_KEY && printf '%s\n' "$OWNER_KEY" | python3 server/agent_host.py --config config.json --enroller-mint; unset OWNER_KEY
# 3. give it a name people can find, and check it can reach the relay
python3 server/agent_host.py --config config.json --enroller-profile
python3 server/agent_host.py --config config.json --enroller-check
```

Then add to `config.json` and restart:

```json
"enroller": {"enabled": true, "buzz_bin": "buzz", "name": "Enroller"}
```

The bot works on the host's default community (`relay_url`). People must be members of that community to DM it. Another community needs its own host config or its owner to mint a tag there.

## Manage the guest list

Owners in the config always count. Everyone else is added by you, or asks and you approve in Buzz.

```sh
python3 server/agent_host.py --config config.json --add-user npub1... --name Ron   # add (or restore) someone
python3 server/agent_host.py --config config.json --list-users                       # name, key, tokens, last used
python3 server/agent_host.py --config config.json --revoke-user npub1...             # remove: their tokens stop working
```

To retire the shared token set `"shared_token": false` and restart. Only personal tokens work after that.

## If it does not work

- Connect says the host does not offer it: `enroller` is not enabled or the bot's files are missing (see `journalctl --user -u agent-host` for "enroller: enabled but not set up").
- Waiting forever after sending the code: the person is not in the same community as the bot, or the bot lost relay access. Run `--enroller-check`.
- "Access ... was removed": they were revoked. `--add-user` restores them.
- The audit log (`audit.log`) has `enroll_*` events: requested, approved, denied, connected, delivered, and `enroll_check_failed` with the reason.
