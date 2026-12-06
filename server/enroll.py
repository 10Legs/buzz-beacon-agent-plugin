"""Personal tokens, the guest list, and "Connect by DM" enrolment for agent_host.py. Standard library only.

The problem: Buzz Desktop sends nothing that proves who a person is when it creates or deletes an agent, so the
service used one shared token. This module replaces the shared token with one token per person, handed out like a
TV pairing code:

  1. the plugin asks the service for a one-time code (POST /enroll/start);
  2. the person sends that code in a direct message to the service's bot, inside Buzz;
  3. the bot reads the DM. Every Buzz message is signed by its sender and the signature is checked here, so the
     sender's key is proof of who they are. If that key is on the guest list, the service makes them a personal
     token and the plugin, which has been asking "done yet?", receives it once.

There is no background loop: the DM check runs inside the plugin's "done yet?" request (see Enroller.check), and only
while a code is open. Tokens are stored as SHA-256 hashes; the plain token only ever exists in memory until delivered.
"""
import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import subprocess
import threading
import time
from pathlib import Path

HEX64 = re.compile(r"^[0-9a-f]{64}$")
CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O/1/I/L, easy to read aloud
WORDS = ("maple river amber cedar delta ember falcon garnet harbor indigo jasper kettle lantern meadow nectar orchid "
         "pebble quartz raven saffron tundra umber velvet willow yarrow zephyr acorn bramble cobalt dune fennel "
         "glacier hazel iris juniper kestrel lotus mango nutmeg olive poppy quince reed sorrel thistle violet "
         "walnut aster birch clover dahlia elm fig ginger heron ivy jade kiwi lilac mint nettle oak pine").split()
CODE_TTL = 600            # seconds a code stays valid
KEEP_AFTER = 900          # seconds an expired record is kept so a late poll can say "expired"
MAX_OPEN = 30             # open codes at once; /enroll/start is public, so this bounds memory
MIN_CHECK_GAP = 2.0       # never check the bot's DMs more often than this
MAX_DMS = 60              # DM conversations read per check
CHECK_BUDGET = 12.0       # seconds one check may spend reading DMs before it stops and lets the next poll go on
SEEN_MAX = 4000
ADMIN_RE = re.compile(r"^\s*(approve|deny)\s+([A-Za-z0-9]{3})-?([A-Za-z0-9]{3})\b", re.I)

_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


class EnrollError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code, self.msg = code, msg


class BotError(Exception):
    """The bot could not talk to the relay (CLI missing, relay down, not admitted...)."""


# ------------------------------------------------------------------ bech32 (npub)
def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _decode(s, hrp_want):
    s = (s or "").strip().lower()
    hrp, sep, data = s.rpartition("1")
    if hrp != hrp_want or not sep or any(c not in _B32 for c in data):
        raise ValueError(f"not a {hrp_want} key")
    vals = [_B32.index(c) for c in data]
    if _polymod(_hrp_expand(hrp) + vals) != 1:
        raise ValueError(f"bad {hrp_want} checksum (a typo?)")
    bits, acc, out = 0, 0, []
    for v in vals[:-6]:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if len(out) != 32:
        raise ValueError(f"a {hrp_want} key holds 32 bytes")
    return bytes(out).hex()


def to_hex_pub(s):
    """64 hex characters or an npub1... -> 64 hex characters. ValueError if it is neither."""
    s = (s or "").strip().lower()
    if HEX64.match(s):
        return s
    try:
        return _decode(s, "npub")
    except ValueError as e:
        raise ValueError("not a public key: use 64 hex characters or an npub1...") if "not a npub" in str(e) else e


def to_hex_secret(s):
    """64 hex characters or an nsec1... -> 64 hex characters (what the owner's key looks like in Buzz)."""
    s = (s or "").strip().lower()
    return s if HEX64.match(s) else _decode(s, "nsec")


def to_npub(hexpub):
    raw = bytes.fromhex(hexpub)
    bits, acc, vals = 0, 0, []
    for b in raw:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            vals.append((acc >> bits) & 31)
    if bits:
        vals.append((acc << (5 - bits)) & 31)
    poly = _polymod(_hrp_expand("npub") + vals + [0] * 6) ^ 1
    vals += [(poly >> 5 * (5 - i)) & 31 for i in range(6)]
    return "npub1" + "".join(_B32[v] for v in vals)


# ------------------------------------------------------------------ signed events
def event_ok(ev, verify):
    """True if ev is a well-formed Nostr event whose id and Schnorr signature check out (verify = schnorr_verify)."""
    try:
        if not isinstance(ev, dict):
            return False
        if not (HEX64.match(ev["pubkey"]) and HEX64.match(ev["id"]) and re.fullmatch(r"[0-9a-f]{128}", ev["sig"])):
            return False
        ser = json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
                         separators=(",", ":"), ensure_ascii=False)
        if hashlib.sha256(ser.encode()).hexdigest() != ev["id"]:
            return False
        return bool(verify(bytes.fromhex(ev["pubkey"]), bytes.fromhex(ev["id"]), bytes.fromhex(ev["sig"])))
    except (KeyError, TypeError, ValueError):
        return False


# ------------------------------------------------------------------ guest list and personal tokens
class Users:
    """<base>/users.json, mode 600: {"users": {pubkey: {name, status, added, via, tokens: [{sha256, created, last_used, label}]}}}.
    status: approved | revoked. Plain tokens are never stored."""

    _LOCKS = {}
    _LOCKS_GUARD = threading.Lock()

    def __init__(self, path, now=time.time):
        self.path, self.now = Path(path), now
        with Users._LOCKS_GUARD:   # one lock per file for the whole process, however many Users objects exist
            self.lock = Users._LOCKS.setdefault(str(self.path), threading.RLock())
        self._depth = 0

    @contextlib.contextmanager
    def _txn(self):
        """Exclusive access to the file: the process-wide lock plus a file lock (so the command line is covered too)."""
        with self.lock:
            if self._depth:
                yield
                return
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path.with_name(self.path.name + ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self._depth = 1
                yield
            finally:
                self._depth = 0
                os.close(fd)

    def _load(self):
        try:
            text = self.path.read_text()
        except FileNotFoundError:
            return {"users": {}}
        try:
            d = json.loads(text)
        except ValueError:
            raise EnrollError(500, "the guest list file is damaged; fix or restore users.json")
        if not isinstance(d, dict) or not isinstance(d.get("users"), dict):
            raise EnrollError(500, "the guest list file is damaged; fix or restore users.json")
        return d

    def _save(self, d):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name("%s.%d.%s.tmp" % (self.path.name, os.getpid(), secrets.token_hex(4)))
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(json.dumps(d, indent=1))
        os.replace(tmp, self.path)

    def add(self, pub, name=None, via="admin"):
        """Put a person on the guest list (or restore a revoked one). Returns their record."""
        pub = to_hex_pub(pub)
        with self._txn():
            d = self._load()
            u = d["users"].setdefault(pub, {"tokens": [], "added": int(self.now()), "via": via})
            u["status"] = "approved"
            if name:
                u["name"] = str(name).strip()[:60]
            u.setdefault("name", "user-" + pub[:8])
            self._save(d)
            return dict(u)

    def revoke(self, pub):
        """Remove access: their tokens stop working at once. False if they were never on the list."""
        pub = to_hex_pub(pub)
        with self._txn():
            d = self._load()
            u = d["users"].get(pub)
            if not u:
                return False
            u["status"], u["tokens"] = "revoked", []
            self._save(d)
            return True

    def status(self, pub):
        return self._load()["users"].get(pub, {}).get("status")

    def approved(self):
        return {p for p, u in self._load()["users"].items() if u.get("status") == "approved"}

    def name(self, pub):
        return self._load()["users"].get(pub, {}).get("name") or ("user-" + pub[:8])

    def rows(self):
        out = []
        for p, u in sorted(self._load()["users"].items(), key=lambda kv: kv[1].get("added", 0)):
            used = max([t.get("last_used") or 0 for t in u.get("tokens", [])] or [0])
            out.append({"pubkey": p, "npub": to_npub(p), "name": u.get("name"), "status": u.get("status"),
                        "added": u.get("added"), "via": u.get("via"), "tokens": len(u.get("tokens", [])),
                        "last_used": used or None})
        return out

    def issue_token(self, pub, label="plugin"):
        """A new personal token for an approved person. The plain token is returned once and never stored."""
        with self._txn():
            d = self._load()
            u = d["users"].get(pub)
            if not u or u.get("status") != "approved":
                raise EnrollError(403, "not on the guest list")
            tok = "bu1_" + secrets.token_hex(24)
            u["tokens"].append({"sha256": hashlib.sha256(tok.encode()).hexdigest(), "created": int(self.now()),
                                "last_used": None, "label": label})
            self._save(d)
            return tok

    def find(self, token):
        """The public key a token belongs to, or None. Notes last use (at most once an hour per token)."""
        if not token or not token.startswith("bu1_"):
            return None
        h = hashlib.sha256(token.encode()).hexdigest()
        d = self._load()
        for p, u in d["users"].items():
            if u.get("status") != "approved":
                continue
            for t in u.get("tokens", []):
                if secrets.compare_digest(t.get("sha256", ""), h):
                    if (t.get("last_used") or 0) < self.now() - 3600:
                        with self._txn():
                            d2 = self._load()
                            for t2 in d2["users"].get(p, {}).get("tokens", []):
                                if t2.get("sha256") == h:
                                    t2["last_used"] = int(self.now())
                            self._save(d2)
                    return p
        return None


# ------------------------------------------------------------------ the bot's connection to Buzz
class BuzzCli:
    """The bot's relay access, through the `buzz` command line tool (the same one the agents use).
    The key and auth tag go in the child's environment, never in its arguments."""

    def __init__(self, binary, relay, key, tag, timeout=20):
        self.binary, self.relay, self.key, self.tag, self.timeout = binary, relay, key, tag, timeout

    def _run(self, *args, stdin=None):
        env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "HOME": os.environ.get("HOME", ""),
               "BUZZ_RELAY_URL": self.relay, "BUZZ_PRIVATE_KEY": self.key, "BUZZ_AUTH_TAG": self.tag}
        try:
            r = subprocess.run([self.binary, *args], env=env, input=stdin, capture_output=True, text=True,
                               timeout=self.timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise BotError(f"buzz CLI: {type(e).__name__}")
        if r.returncode != 0:
            raise BotError(f"buzz CLI exit {r.returncode}: {(r.stderr or r.stdout).strip()[:200]}")
        try:
            return json.loads(r.stdout) if r.stdout.strip() else {}
        except ValueError:
            raise BotError("buzz CLI returned something that is not JSON")

    def ping(self):
        self._run("channels", "list")

    def dm_channels(self):
        out = self._run("channels", "list")
        return [c["channel_id"] for c in out if isinstance(c, dict) and c.get("name") == "DM" and c.get("channel_id")]

    def messages(self, channel, since):
        out = self._run("messages", "get", "--channel", channel, "--since", str(int(since)), "--limit", "50")
        return out if isinstance(out, list) else []

    def send(self, channel, text):
        self._run("messages", "send", "--channel", channel, "--content", "-", stdin=text)

    def open_dm(self, pub):
        return self._run("dms", "open", "--pubkey", pub).get("dm_id")

    def display_name(self, pub):
        try:
            out = self._run("users", "get", "--pubkey", pub)
            row = out[0] if isinstance(out, list) and out else out
            for k in ("display_name", "name"):
                if isinstance(row, dict) and isinstance(row.get(k), str) and row[k].strip():
                    return row[k].strip()[:60]
        except BotError:
            pass
        return None

    def set_profile(self, name, about):
        self._run("users", "set-profile", "--name", name, "--about", about)


# ------------------------------------------------------------------ enrolment
class Enroller:
    """Open Connect codes (memory only: a restart drops them and people just press Connect again) and the DM check."""

    def __init__(self, users, bot, bot_pub, admins, verify, host_name, bot_name="Enroller", now=time.time):
        self.users, self.bot, self.bot_pub, self.admins_fn = users, bot, bot_pub, admins
        self.verify, self.host_name, self.bot_name, self.now = verify, host_name, bot_name, now
        self.lock = threading.Lock()
        self.check_lock = threading.Lock()
        self.records = {}
        self.seen = []
        self.last_check = 0.0
        self.audit = lambda *a, **k: None

    def _gc(self):
        t = self.now()
        for i in [i for i, r in self.records.items() if t > r["expires"] + KEEP_AFTER]:
            del self.records[i]

    def _open(self, r):
        return r["status"] in ("waiting", "pending_approval") and self.now() <= r["expires"]

    def bot_info(self):
        return {"name": self.bot_name, "pubkey": self.bot_pub, "npub": to_npub(self.bot_pub)}

    def start(self):
        with self.lock:
            self._gc()
            if sum(1 for r in self.records.values() if self._open(r)) >= MAX_OPEN:
                raise EnrollError(429, "too many people connecting right now, try again in a few minutes")
            used = {r["code"] for r in self.records.values()}
            while True:
                code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))
                if code not in used:
                    break
            rid = secrets.token_urlsafe(16)
            t = self.now()
            self.records[rid] = {"code": code, "word": secrets.choice(WORDS), "created": t, "expires": t + CODE_TTL,
                                 "status": "waiting", "sender": None, "channel": None, "token": None,
                                 "delivered": False, "notified": False}
            return {"id": rid, "code": code[:3] + "-" + code[3:], "word": self.records[rid]["word"],
                    "expires_in": CODE_TTL, "host_name": self.host_name, "bot": self.bot_info()}

    def poll(self, rid):
        """What the plugin asks every few seconds. Runs one DM check first (see check())."""
        with self.lock:
            r = self.records.get(rid)
        if r is None:
            raise EnrollError(404, "unknown or forgotten code: press Connect again")
        try:
            self.check()
        except BotError as e:
            self.audit("enroll_check_failed", error=str(e)[:200])
        with self.lock:
            r = self.records.get(rid)
            if r is None:
                raise EnrollError(404, "unknown or forgotten code: press Connect again")
            if r["status"] in ("waiting", "pending_approval") and self.now() > r["expires"]:
                r["status"] = "expired"
            out = {"status": r["status"], "expires_in": max(0, int(r["expires"] - self.now()))}
            if r["status"] == "connected":
                out["word"] = r["word"]
                if r["token"] and not r["delivered"]:
                    out["token"], r["token"], r["delivered"] = r["token"], None, True
                    self.audit("enroll_delivered", pubkey=r["sender"])
                else:
                    out["delivered"] = True
            return out

    # -- the DM check -------------------------------------------------------------------------
    def check(self):
        with self.lock:
            self._gc()
            open_ = [r for r in self.records.values() if self._open(r)]
        if not open_:
            return
        if not self.check_lock.acquire(blocking=False):  # someone else is checking: share their result
            return
        try:
            if time.monotonic() - self.last_check < MIN_CHECK_GAP:
                return
            self.last_check = time.monotonic()
            since = int(min(r["created"] for r in open_)) - 60
            events, deadline = [], time.monotonic() + CHECK_BUDGET
            for ch in self.bot.dm_channels()[:MAX_DMS]:
                if time.monotonic() > deadline:  # a slow relay must not hold the plugin's request open; the next poll continues
                    break
                for ev in self.bot.messages(ch, since):
                    events.append((ch, ev))
            events.sort(key=lambda p: (p[1].get("created_at") or 0) if isinstance(p[1], dict) else 0)
            for ch, ev in events:
                self._handle(ch, ev)
        finally:
            self.check_lock.release()

    def _handle(self, ch, ev):
        eid = ev.get("id") if isinstance(ev, dict) else None
        if not isinstance(eid, str) or eid in self.seen:
            return
        self.seen.append(eid)
        del self.seen[:-SEEN_MAX]
        if ev.get("pubkey") == self.bot_pub or ev.get("kind") != 9:
            return
        if not event_ok(ev, self.verify):
            self.audit("enroll_bad_event", id=eid[:16])
            return
        sender, text = ev["pubkey"], str(ev.get("content") or "")
        if sender in self.admins_fn():
            m = ADMIN_RE.match(text)
            if m:
                return self._admin_command(ch, sender, m.group(1).lower(), (m.group(2) + m.group(3)).upper())
        norm = re.sub(r"[^A-Z0-9]", "", text.upper())
        with self.lock:
            hit = next((r for r in self.records.values() if self._open(r) and r["code"] in norm), None)
            if hit is None or (hit["sender"] not in (None, sender)):
                return
            hit["sender"], hit["channel"] = sender, ch
            status = self.users.status(sender)
            allowed = sender in self.admins_fn() or status == "approved"
            if status == "revoked" and sender not in self.admins_fn():
                hit["status"] = "denied"
        if hit["status"] == "denied":
            self._say(ch, "Access to this agent host was removed for your key. Ask its admin if that is a mistake.")
        elif allowed:
            self._complete(hit)
        else:
            self._request_approval(hit, ch, sender)

    def _say(self, ch, text):
        try:
            self.bot.send(ch, text)
        except BotError as e:
            self.audit("enroll_reply_failed", error=str(e)[:200])

    def _complete(self, r):
        sender = r["sender"]
        if self.users.status(sender) != "approved":  # a configured admin: put them on the list once
            self.users.add(sender, self.bot.display_name(sender), via="owner")
        tok = self.users.issue_token(sender, label="connect")
        with self.lock:
            r["token"], r["status"] = tok, "connected"
        self.audit("enroll_connected", pubkey=sender, name=self.users.name(sender))
        self._say(r["channel"], f"Connected, {self.users.name(sender)}. Your confirmation word is: {r['word']}\n\n"
                                "Buzz Desktop should show the same word. If it does not, or you did not just press "
                                f"Connect, do not go on: tell the admin of {self.host_name}.")

    def _request_approval(self, r, ch, sender):
        with self.lock:
            r["status"] = "pending_approval"
            first = not r["notified"]
            r["notified"] = True
        if not first:
            return
        who = self.bot.display_name(sender) or "(no name)"
        self.audit("enroll_requested", pubkey=sender)
        self._say(ch, f"Thanks. I have asked the admin of {self.host_name} to approve you. Keep the Connect screen open.")
        pretty = r["code"][:3] + "-" + r["code"][3:]
        for adm in sorted(self.admins_fn())[:5]:
            try:
                dm = self.bot.open_dm(adm)
                if dm:
                    self.bot.send(dm, f"{who} ({to_npub(sender)}) wants to connect to the agent host {self.host_name}.\n"
                                      f"Reply `approve {pretty}` to allow them or `deny {pretty}` to refuse. "
                                      "The code expires in a few minutes.")
            except BotError as e:
                self.audit("enroll_notify_failed", error=str(e)[:200])

    def _admin_command(self, ch, admin, verb, code):
        with self.lock:
            r = next((x for x in self.records.values() if x["code"] == code and self._open(x)
                      and x["status"] == "pending_approval"), None)
        if r is None:
            return self._say(ch, "No request is waiting under that code (it may have expired).")
        if verb == "deny":
            with self.lock:
                r["status"] = "denied"
            self.audit("enroll_denied", pubkey=r["sender"], by=admin)
            self._say(ch, "Denied.")
            return self._say(r["channel"], "The admin of this host declined your request.")
        self.users.add(r["sender"], self.bot.display_name(r["sender"]), via="approved by " + to_npub(admin)[:12])
        self.audit("enroll_approved", pubkey=r["sender"], by=admin)
        self._complete(r)
        self._say(ch, f"Approved {self.users.name(r['sender'])}.")


def new_key():
    return secrets.token_hex(32)
