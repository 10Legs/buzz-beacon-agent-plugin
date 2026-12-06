#!/usr/bin/env python3
"""buzz-beacon-agent-plugin: create and manage Buzz agents that run on a server you control.

A small HTTP service, Python 3 standard library only. The Buzz desktop plugin in ../plugin calls it, so a
person can click "New agent" in Buzz and get an agent running on this machine, owned by them, without the
agent's private key ever touching their laptop.

  POST   /provision   {name, harness, folder, ...}   -> {pubkey}   agent created, NOT started
  POST   /activate    {pubkey, auth}                 -> {ok}       owner-signed auth tag verified, unit started
  GET    /agent/<pubkey>                              -> config     (secret env values are never returned)
  PUT    /agent/<pubkey>   {fields}                   -> {ok}       edit; restarts the agent if it is running
  DELETE /agent/<pubkey>                              -> {ok}       stops it and deletes its key; the folder is kept
  GET    /info                                        -> {version, host_name, relay_url, allow_any_relay, accepted_relays, ...}  (token needed)
  GET    /relays                                      -> relays this host uses or accepts, with NIP-11 names (informational)
  GET    /health                                      -> {ok: true}  (no token; for monitoring)
  GET    /plugin/ , /plugin/agent-host.json, /plugin/manifest.json, /plugin/plugin.js
                                                      -> the Desktop plugin for THIS server (no token; only when public_origin is set)
  POST   /enroll/start                                -> {id, code, word, bot, ...}  a one-time Connect code (no token; needs the enrolment bot)
  GET    /enroll/<id>                                 -> {status, token?, word?}  the plugin asks until the person has DMed the code to the bot

Security model, in short (full version in docs/SECURITY.md):
  * every request except /health, the public /plugin/ files and /enroll/ needs "Authorization: Bearer <token>": the shared
    admin token, or a personal token made by Connect (docs/ENROLLMENT.md). A person with a personal token sees and edits
    only the agents they created;
  * /activate also needs the owner's own signature (a NIP-OA auth tag), checked against an allowlist;
  * names, paths and env var names are validated; nothing user-supplied reaches a shell;
  * the relay an agent registers on is chosen once at /provision (relay_url), validated, and never changed;
  * secrets are written mode 600 and never logged or returned.

Run:  agent_host.py --config config.json [--init]
"""
import argparse
import hashlib
import hmac
import html
import ipaddress
import json
import os
import re
import secrets as pysecrets
import shutil
import socket
import subprocess
import sys
import time
import threading
import urllib.request
from urllib.parse import quote
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enroll  # noqa: E402
import plugin_build  # noqa: E402

VERSION = "0.2.0"
HARNESSES = ("opencode", "codex", "claude")
NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}$")
ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
BLOCKED_ENV_EXACT = {"PATH", "HOME", "SHELL", "USER", "LOGNAME", "PWD", "IFS", "ENV", "BASH_ENV",
                     "PYTHONPATH", "NODE_OPTIONS", "ANTHROPIC_MODEL", "OPENCODE_CONFIG"}
BLOCKED_ENV_PREFIX = ("BUZZ_", "LD_", "DYLD_", "SYSTEMD_")
RESERVED_NAMES = {"new", "list", "all", "root", "admin", "health"}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")
MAX_BODY = 256 * 1024

CREATE_FIELDS = {"name", "display_name", "description", "avatar_url", "system_prompt", "harness", "model",
                 "provider", "effort_level", "respond_to", "respond_to_allowlist", "session_policy",
                 "parallelism", "name_pool", "env_vars", "folder", "owner", "relay_url"}
# relay_url is fixed at creation: it is not editable.
EDIT_FIELDS = (CREATE_FIELDS - {"name", "harness", "folder", "owner", "relay_url"}) | {
    "agent_command", "agent_args", "auto_restart_on_config_change"}

DEFAULT_CONFIG = {
    "listen_host": "127.0.0.1",
    "listen_port": 8795,
    # Everything the service owns lives under base_dir: agents/ (env files, launchers, prompts, state),
    # secrets/ (agent keys), audit.log, token.
    "base_dir": "~/buzz-beacon-agent-plugin",
    "relay_url": "wss://your-relay.example",
    # Where the agents RUN, shown to people in the plugin (e.g. "castitat"). Default: this machine's host name.
    "host_name": None,
    # The HTTPS origin people reach this service at (https://host[:port], no path). When set, the service serves its
    # own Buzz Desktop plugin, built for that origin, at <public_origin>/plugin/ (no token needed; nothing secret in it).
    # Unset: those routes answer 404.
    "public_origin": None,
    # Name of the agent type in Desktop for the served plugin. Default: host_name.
    "plugin_label": None,
    # false: only relay_url and extra_relays may be used. true: any valid public wss:// relay, except the deny list.
    "allow_any_relay": False,
    "extra_relays": [],
    # Optional file, one wss:// URL per line ('#' comments), added to extra_relays. Re-read on every request.
    "extra_relays_file": None,
    # One wss:// URL per line, '#' comments. Default: <base_dir>/relays.deny
    "relay_deny_file": None,
    # 64-char hex public keys allowed to create agents. Your own key, from the Buzz app.
    "owners": [],
    # Optional file, one 64-char hex public key per line ('#' comments), added to owners. Re-read on every request,
    # so adding a line takes effect without a restart.
    "owners_file": None,
    # Where the per-agent state files and the audit log live. Relative paths are inside base_dir.
    # Defaults: <base_dir>/agents/.state and <base_dir>/audit.log
    "state_dir": None,
    "audit_log": None,
    # Folder guard for agents this service did not create: also treat the directory named by `cd <dir>` in every
    # launcher matching this glob (relative to <base_dir>/agents) as taken, e.g. "*-launch". Default: off.
    "launcher_scan_glob": None,
    # Existing folders an agent may be pointed at must resolve inside one of these.
    "folder_roots": ["~/projects"],
    # "Create a new folder" makes <new_folder_root>/<agent name>.
    "new_folder_root": "~/projects",
    "use_systemd": True,
    "systemctl_args": ["--user"],
    "systemd_user_dir": "~/.config/systemd/user",
    # One template unit runs every agent, see deploy/buzz-agent@.service.example.
    "unit_template": "buzz-agent@{name}.service",
    "unactivated_ttl_secs": 24 * 3600,
    # PATH given to the agents. Default: the PATH this service runs with.
    "agent_path": None,
    # How each harness is started. {opencode_bin}/{npx_bin} are resolved from PATH if not set.
    "opencode_bin": "opencode",
    "opencode_config_file": None,
    "npx_bin": "npx",
    "claude_adapter_package": "@agentclientprotocol/claude-agent-acp",
    "codex_adapter_package": "@zed-industries/codex-acp",
    # Optional: publishes the agent's profile (kind:0) after activation. A command list; see docs/INSTALL.md.
    "profile_publisher": None,
    # Working directory for the profile publisher (where its node_modules live). Default: this service's own.
    "profile_publisher_cwd": None,
    "agent_idle_timeout_secs": 300,
    # The guest list and personal tokens (hashed). Default: <base_dir>/users.json
    "users_file": None,
    # true: the token file still works as an admin token. false: only personal tokens work (the shared token is retired).
    "shared_token": True,
    # Connect-by-DM enrolment, see docs/ENROLLMENT.md. Needs the `buzz` CLI, `--enroller-init` and `--enroller-mint`.
    # {"enabled": true, "buzz_bin": "buzz", "name": "Enroller"}
    "enroller": {},
}


class ApiError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code, self.msg = code, msg


# ------------------------------------------------------------------ configuration
class Cfg:
    def __init__(self, raw):
        c = {**DEFAULT_CONFIG, **raw}
        self.raw = c
        self.listen_host = c["listen_host"]
        self.listen_port = int(c["listen_port"])
        self.base = Path(os.path.expanduser(c["base_dir"])).resolve()
        self.agents = self.base / "agents"
        self.secrets = self.base / "secrets"
        self.prompts = self.agents / "prompts"
        self.state = self.base_path(c.get("state_dir")) if c.get("state_dir") else self.agents / ".state"
        self.audit_path = self.base_path(c.get("audit_log")) if c.get("audit_log") else self.base / "audit.log"
        self.launcher_glob = c.get("launcher_scan_glob")
        self.token_file = Path(os.path.expanduser(c.get("token_file") or str(self.base / "token")))
        self.relay_url = norm_relay_cfg(c["relay_url"], "relay_url")
        self.host_name = (c.get("host_name") or socket.gethostname().split(".")[0]).strip()
        self.public_origin = None
        if c.get("public_origin"):
            try:
                self.public_origin = plugin_build.check_origin(c["public_origin"])
            except ValueError:
                raise SystemExit("config: public_origin must be https://host[:port] with no path or trailing slash")
        self.plugin_label = (c.get("plugin_label") or "").strip() or None
        if self.plugin_label and not plugin_build.LABEL_RE.fullmatch(self.plugin_label):
            raise SystemExit("config: plugin_label must be 1-40 characters: letters, digits, space, . _ -")
        self.allow_any_relay = bool(c["allow_any_relay"])
        self._extra_cfg = sorted({norm_relay_cfg(r, "extra_relays") for r in c["extra_relays"]} - {self.relay_url})
        self.extra_relays_file = Path(os.path.expanduser(c["extra_relays_file"])) if c.get("extra_relays_file") else None
        self.deny_file = Path(os.path.expanduser(c.get("relay_deny_file") or str(self.base / "relays.deny")))
        self._owners_cfg = {o.lower() for o in c["owners"]}
        self.owners_file = Path(os.path.expanduser(c["owners_file"])) if c.get("owners_file") else None
        self.roots = [Path(os.path.expanduser(p)).resolve() for p in c["folder_roots"]]
        self.new_folder_root = Path(os.path.expanduser(c["new_folder_root"])).resolve()
        self.use_systemd = bool(c["use_systemd"])
        self.systemctl_args = list(c["systemctl_args"])
        self.units_dir = Path(os.path.expanduser(c["systemd_user_dir"]))
        self.unit_template = c["unit_template"]
        self.ttl = int(c["unactivated_ttl_secs"])
        self.agent_path = c["agent_path"] or os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
        self.opencode_bin = c["opencode_bin"]
        self.opencode_config_file = c["opencode_config_file"]
        self.npx_bin = c["npx_bin"]
        self.claude_pkg = c["claude_adapter_package"]
        self.codex_pkg = c["codex_adapter_package"]
        self.profile_publisher = c["profile_publisher"]
        self.profile_cwd = os.path.expanduser(c["profile_publisher_cwd"]) if c.get("profile_publisher_cwd") else None
        self.idle_timeout = int(c["agent_idle_timeout_secs"])
        self.users_file = self.base_path(c["users_file"]) if c.get("users_file") else self.base / "users.json"
        self.shared_token = bool(c["shared_token"])
        self.enroller_cfg = dict(c.get("enroller") or {})
        for o in self._owners_cfg:
            if not HEX64.match(o):
                raise SystemExit(f"config: owner {o!r} is not a 64-character hex public key")

    def base_path(self, p):
        p = Path(os.path.expanduser(p))
        return p if p.is_absolute() else self.base / p

    @staticmethod
    def _file_lines(f):
        if not f or not f.exists():
            return []
        out = []
        for line in f.read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                out.append(line)
        return out

    @property
    def owners(self):
        """Owners from config plus owners_file (read each time). Malformed lines in the file are ignored."""
        return self._owners_cfg | {x.lower() for x in self._file_lines(self.owners_file) if HEX64.match(x.lower())}

    @owners.setter
    def owners(self, v):
        self._owners_cfg = set(v)

    @property
    def extra_relays(self):
        """extra_relays from config plus extra_relays_file (read each time); invalid lines are skipped and logged."""
        out = set(self._extra_cfg)
        for line in self._file_lines(self.extra_relays_file):
            try:
                out.add(norm_relay(line))
            except ApiError:
                audit("bad_relay_line", line=line[:80])
        return sorted(out - {self.relay_url})

    @extra_relays.setter
    def extra_relays(self, v):
        self._extra_cfg = list(v)

    def unit(self, name):
        return self.unit_template.format(name=name)


CFG = None  # set in main() / by tests
ENROLLER = None  # enroll.Enroller when the enrolment bot is set up; set in main() / by tests


def users():
    return enroll.Users(CFG.users_file)


def allowed_signers():
    """Keys whose auth tag may activate an agent here: the configured owners and everyone on the guest list."""
    return CFG.owners | users().approved()


RELAY_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
RELAY_RE = re.compile(rf"^wss://((?:{RELAY_LABEL}\.)*{RELAY_LABEL})(?::([0-9]{{1,5}}))?$")


def norm_relay(url):
    """wss://host[:port] only: lowercase, no trailing slash, no path/query/userinfo/whitespace. Else ApiError 400."""
    if not isinstance(url, str):
        raise ApiError(400, "relay_url must be a string")
    if re.search(r"\s", url) or len(url) > 300:
        raise ApiError(400, "relay_url must not contain spaces or line breaks")
    u = url.lower().rstrip("/")
    m = RELAY_RE.fullmatch(u)
    if not m or (m.group(2) and not 1 <= int(m.group(2)) <= 65535):
        raise ApiError(400, "relay_url must look like wss://host or wss://host:port (no path, query or credentials)")
    return u


def norm_relay_cfg(url, key):
    try:
        return norm_relay(url)
    except ApiError as e:
        raise SystemExit(f"config: {key} {url!r}: {e.msg}")


def relay_host(u):
    return u[len("wss://"):].split(":")[0]


def resolve_host(host):
    """IP addresses a name resolves to. Replaced in tests; raises socket.gaierror if it does not resolve."""
    return [sa[0] for _f, _t, _p, _c, sa in socket.getaddrinfo(host, None)]


def check_relay_host(u):
    """A relay must be a public host NAME: never an IP, a local name, or a name that points back at this machine/LAN."""
    host = relay_host(u)
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal", ".lan")):
        raise ApiError(400, "relay_url must be a public community address, not a local name")
    try:
        ipaddress.ip_address(host)
        raise ApiError(400, "relay_url must be a community host name, not an IP address")
    except ValueError:
        pass
    if re.fullmatch(r"[0-9.x]+", host):  # 2130706433, 0x7f.1 and friends: an IP in disguise
        raise ApiError(400, "relay_url must be a community host name, not an IP address")
    try:
        addrs = resolve_host(host)
    except (socket.gaierror, UnicodeError):
        raise ApiError(400, f"{host} does not resolve; check the community address")
    for a in addrs:
        ip = ipaddress.ip_address(a.split("%")[0])
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ApiError(400, "relay_url resolves to a local address; refused")


def denied_relays():
    out = set()
    if CFG.deny_file.exists():
        for line in CFG.deny_file.read_text().splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                try:
                    out.add(norm_relay(line))
                except ApiError:
                    audit("bad_deny_line", line=line[:80])
    return out


def relay_of(cfg):
    """The relay an agent registers on. Agents created before relay_url existed use the config default."""
    return cfg.get("relay_url") or CFG.relay_url


def relays_in_use():
    out = set()
    for f in CFG.state.glob("*.json"):
        try:
            out.add(relay_of(json.loads(f.read_text())["config"]))
        except Exception:
            pass
    return out


def check_relay(raw):
    """Validate the relay asked for at provision time. Returns (normalised url, is_new_to_this_host)."""
    r = norm_relay(raw)
    if r in denied_relays():
        raise ApiError(403, f"{r} is blocked on this host ({CFG.deny_file.name})")
    if r == CFG.relay_url:
        return r, False
    if not CFG.allow_any_relay and r not in CFG.extra_relays:
        raise ApiError(403, f"{r} is not accepted by this host; it serves " + ", ".join([CFG.relay_url] + CFG.extra_relays))
    check_relay_host(r)
    return r, r not in CFG.extra_relays and r not in relays_in_use()


_NIP11 = {}


def relay_name(url):
    """Best-effort display name from NIP-11 (cached 10 minutes). Never raises."""
    hit = _NIP11.get(url)
    if hit and time.time() - hit[0] < 600:
        return hit[1]
    try:
        name = fetch_nip11_name(url) or None
    except Exception:
        name = None
    _NIP11[url] = (time.time(), name)
    return name


def fetch_nip11_name(url):
    req = urllib.request.Request("https://" + url[len("wss://"):], headers={"Accept": "application/nostr+json"})
    with urllib.request.urlopen(req, timeout=4) as r:
        return json.loads(r.read(65536)).get("name")


def accepted_relays():
    return [CFG.relay_url] + CFG.extra_relays


def relays_view():
    urls = sorted(set(accepted_relays()) | relays_in_use(), key=lambda u: (u != CFG.relay_url, u))
    return {"allow_any_relay": CFG.allow_any_relay,
            "relays": [{"url": u, "name": relay_name(u), "default": u == CFG.relay_url} for u in urls]}


def audit(event, **kw):
    kw.pop("env_vars", None)  # names only, never values; callers pass env_names
    CFG.audit_path.parent.mkdir(parents=True, exist_ok=True)
    with open(CFG.audit_path, "a") as f:
        f.write(json.dumps({"ts": int(time.time()), "event": event, **kw}) + "\n")


# ------------------------------------------------------------------ secp256k1 / BIP-340 (pure Python)
_P = 2**256 - 2**32 - 977
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and a[1] != b[1]:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], _P - 2, _P) % _P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], _P - 2, _P) % _P
    x = (lam * lam - a[0] - b[0]) % _P
    return x, (lam * (a[0] - x) - a[1]) % _P


def _mul(pt, k):
    r = None
    while k:
        if k & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r


def _tagged(tag, data):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + data).digest()


def pubkey_of(secret_hex):
    """x-only public key (64 hex chars) of a 32-byte secret key."""
    d = int(secret_hex, 16)
    if not 1 <= d < _N:
        raise ApiError(500, "bad secret key")
    return f"{_mul(_G, d)[0]:064x}"


def schnorr_verify(pub32: bytes, msg32: bytes, sig64: bytes) -> bool:
    try:
        x = int.from_bytes(pub32, "big")
        if x >= _P:
            return False
        y2 = (pow(x, 3, _P) + 7) % _P
        y = pow(y2, (_P + 1) // 4, _P)
        if y * y % _P != y2:
            return False
        pt = (x, y if y % 2 == 0 else _P - y)
        r, s = int.from_bytes(sig64[:32], "big"), int.from_bytes(sig64[32:], "big")
        if r >= _P or s >= _N:
            return False
        e = int.from_bytes(_tagged("BIP0340/challenge", sig64[:32] + pub32 + msg32), "big") % _N
        R = _add(_mul(_G, s), _mul(pt, _N - e))
        return R is not None and R[1] % 2 == 0 and R[0] == r
    except Exception:
        return False


def schnorr_sign(msg32: bytes, secret_hex: str) -> bytes:
    """BIP-340 signature. Only used to mint the enrolment bot's auth tag from the owner's key (--enroller-mint)."""
    d = int(secret_hex, 16)
    if not 1 <= d < _N:
        raise ValueError("bad secret key")
    P = _mul(_G, d)
    if P[1] % 2:
        d = _N - d
    px = P[0].to_bytes(32, "big")
    k = int.from_bytes(_tagged("BIP0340/nonce", d.to_bytes(32, "big") + px + msg32 + pysecrets.token_bytes(32)), "big") % (_N - 1) + 1
    R = _mul(_G, k)
    if R[1] % 2:
        k = _N - k
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged("BIP0340/challenge", rx + px + msg32), "big") % _N
    return rx + ((k + e * d) % _N).to_bytes(32, "big")


def auth_message(agent_pub, conditions):
    """NIP-OA: the owner signs sha256('nostr:agent-auth:<agent pubkey>:<conditions>')."""
    return hashlib.sha256(f"nostr:agent-auth:{agent_pub}:{conditions}".encode()).digest()


def verify_auth_tag(tag, agent_pub, owners):
    """tag = ["auth", owner_hex, conditions, sig_hex]. Returns the owner's key if it is allowed and signed."""
    if not (isinstance(tag, list) and len(tag) == 4 and tag[0] == "auth"):
        raise ApiError(400, "auth must be [\"auth\", owner, conditions, sig]")
    _, owner, cond, sig = tag
    if not (isinstance(owner, str) and HEX64.match(owner) and isinstance(sig, str) and re.match(r"^[0-9a-f]{128}$", sig)):
        raise ApiError(400, "malformed auth tag")
    if not isinstance(cond, str) or "\n" in cond or len(cond) > 512:
        raise ApiError(400, "malformed auth conditions")
    if owner not in owners:
        raise ApiError(403, "owner not allowed to create agents here")
    if not schnorr_verify(bytes.fromhex(owner), auth_message(agent_pub, cond), bytes.fromhex(sig)):
        raise ApiError(403, "auth signature does not verify")
    return owner


# ------------------------------------------------------------------ helpers
def run(*cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60, **kw)


def systemctl(*args):
    if not CFG.use_systemd:
        return 0
    return run("systemctl", *CFG.systemctl_args, *args).returncode


def env_quote(v: str) -> str:
    """systemd EnvironmentFile double-quote form: round-trips quotes, $, backslashes and #."""
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def sh_quote(s):
    return "'" + s.replace("'", "'\"'\"'") + "'"


def write_file(path: Path, text: str, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(path, mode)


def existing_workdirs():
    """Working directories already claimed by other agents."""
    out = set()
    for d in CFG.units_dir.glob("*.service.d"):
        for f in d.glob("*.conf"):
            for m in re.finditer(r"^WorkingDirectory=(.+)$", f.read_text(), re.M):
                out.add(str(Path(m.group(1)).resolve()))
    if CFG.launcher_glob:  # agents started outside this service: `cd <dir>` in their launch scripts
        for f in CFG.agents.glob(CFG.launcher_glob):
            try:
                for m in re.finditer(r"^cd (\S+)", f.read_text(), re.M):
                    out.add(str(Path(m.group(1).strip("'\"")).resolve()))
            except OSError:
                pass
    for f in CFG.state.glob("*.json"):
        try:
            out.add(json.loads(f.read_text())["workdir"])
        except Exception:
            pass
    return out


def resolve_folder(name, folder):
    folder = folder or {"mode": "new"}
    mode = folder.get("mode", "new")
    if mode == "new":
        p = CFG.new_folder_root / name
        if p.exists() and any(p.iterdir()):
            raise ApiError(409, f"{p} already exists and is not empty; use folder.mode=existing")
        return p, True
    if mode != "existing":
        raise ApiError(400, "folder.mode must be new|existing")
    raw = folder.get("path")
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise ApiError(400, "folder.path required")
    p = Path(raw)
    if not p.is_absolute():
        raise ApiError(400, "folder.path must be absolute")
    if ".." in p.parts:
        raise ApiError(400, "folder.path may not contain ..")
    if not p.exists() or not p.is_dir():
        raise ApiError(400, "folder.path does not exist")
    real = p.resolve()  # follows symlinks: the real location must be inside a root
    if real in CFG.roots or not any(r in real.parents for r in CFG.roots):
        raise ApiError(403, "folder must be inside " + " or ".join(str(r) for r in CFG.roots))
    if str(real) in existing_workdirs():
        raise ApiError(409, "folder is already another agent's working directory")
    return real, False


def validate_env_vars(ev):
    if ev is None:
        return {}
    if not isinstance(ev, dict) or len(ev) > 64:
        raise ApiError(400, "env_vars must be an object (max 64)")
    for k, v in ev.items():
        if not isinstance(k, str) or not ENV_NAME_RE.match(k):
            raise ApiError(400, f"bad env var name {k!r}")
        if k in BLOCKED_ENV_EXACT or k.startswith(BLOCKED_ENV_PREFIX):
            raise ApiError(400, f"env var {k} is reserved")
        if not isinstance(v, str) or len(v) > 4096 or re.search(r"[\n\r\x00]", v):
            raise ApiError(400, f"bad value for {k} (string, no newlines, <=4096)")
    return ev


def validate_config(cfg, creating):
    allowed = CREATE_FIELDS if creating else EDIT_FIELDS
    unknown = set(cfg) - allowed
    if unknown:
        raise ApiError(400, "unsupported field(s): " + ", ".join(sorted(unknown)))
    out = {}
    if creating:
        name = cfg.get("name")
        if not isinstance(name, str) or not NAME_RE.match(name) or name in RESERVED_NAMES:
            raise ApiError(400, "name must match [a-z][a-z0-9-]{1,30}")
        out["name"] = name
        if cfg.get("harness") not in HARNESSES:
            raise ApiError(400, "harness must be one of " + ", ".join(HARNESSES))
        out["harness"] = cfg["harness"]
    if cfg.get("name_pool"):
        raise ApiError(400, "name_pool is not supported by buzz-acp")
    if cfg.get("provider"):
        raise ApiError(400, "provider is only used by the buzz-agent harness, which this service does not offer")
    if "agent_command" in cfg or "agent_args" in cfg:
        raise ApiError(400, "agent_command/agent_args are only for the custom harness, which this service does not offer")
    if "display_name" in cfg:
        dn = cfg["display_name"]
        if not isinstance(dn, str) or not dn.strip() or len(dn) > 64 or re.search(r"[\x00-\x1f]", dn):
            raise ApiError(400, "display_name must be 1-64 chars, no control characters")
        out["display_name"] = dn.strip()
    for k, mx in (("description", 280), ("system_prompt", 64 * 1024), ("avatar_url", 2048)):
        if k in cfg:
            if not isinstance(cfg[k], str) or len(cfg[k]) > mx or "\x00" in cfg[k]:
                raise ApiError(400, f"{k} must be a string <= {mx}")
            out[k] = cfg[k]
    if cfg.get("avatar_url") and not re.match(r"^https?://", cfg["avatar_url"]):
        raise ApiError(400, "avatar_url must be http(s)")
    if cfg.get("model") is not None:
        if not isinstance(cfg["model"], str) or not MODEL_RE.match(cfg["model"]):
            raise ApiError(400, "bad model id")
        out["model"] = cfg["model"]
    if cfg.get("effort_level") is not None:
        if not isinstance(cfg["effort_level"], str) or not re.match(r"^[a-z0-9_-]{1,24}$", cfg["effort_level"]):
            raise ApiError(400, "bad effort_level")
        out["effort_level"] = cfg["effort_level"]
    if "respond_to" in cfg:
        if cfg["respond_to"] not in ("owner-only", "anyone", "allowlist"):
            raise ApiError(400, "respond_to must be owner-only|anyone|allowlist")
        out["respond_to"] = cfg["respond_to"]
    al = cfg.get("respond_to_allowlist")
    if al is not None:
        if not isinstance(al, list) or not all(isinstance(x, str) and HEX64.match(x) for x in al) or len(al) > 64:
            raise ApiError(400, "respond_to_allowlist must be a list of 64-char hex pubkeys")
        out["respond_to_allowlist"] = al
    if out.get("respond_to") == "allowlist" and not al:
        raise ApiError(400, "allowlist mode needs at least one pubkey")
    if "session_policy" in cfg:
        if cfg["session_policy"] not in ("channel", "thread"):
            raise ApiError(400, "session_policy must be channel|thread")
        out["session_policy"] = cfg["session_policy"]
    if "parallelism" in cfg:
        p = cfg["parallelism"]
        if not isinstance(p, int) or isinstance(p, bool) or not 1 <= p <= 32:
            raise ApiError(400, "parallelism must be 1..32")
        out["parallelism"] = p
    if "env_vars" in cfg:
        out["env_vars"] = validate_env_vars(cfg["env_vars"])
    if "auto_restart_on_config_change" in cfg:
        out["auto_restart_on_config_change"] = bool(cfg["auto_restart_on_config_change"])
    return out


def launcher_text(name, harness, workdir, model):
    head = (f"#!/bin/bash\n# {name}-launch: generated by buzz-beacon-agent-plugin ({harness})\n"
            f"export PATH={sh_quote(CFG.agent_path)}\ncd {sh_quote(str(workdir))} || exit 1\n")
    if harness == "claude":
        m = f"export ANTHROPIC_MODEL={sh_quote(model)}\n" if model else ""
        return head + m + f'exec {sh_quote(CFG.npx_bin)} -y {sh_quote(CFG.claude_pkg)} "$@"\n'
    if harness == "codex":
        model_arg = 'model="' + model + '"' if model else None
        c = f" -c {sh_quote(model_arg)}" if model_arg else ""
        return head + f'exec {sh_quote(CFG.npx_bin)} -y {sh_quote(CFG.codex_pkg)}{c} "$@"\n'
    oc = f"export OPENCODE_CONFIG={sh_quote(CFG.opencode_config_file)}\n" if CFG.opencode_config_file else ""
    return head + oc + f'exec {sh_quote(CFG.opencode_bin)} "$@"\n'


def render_env(name, st, key, cfg):
    """The agent's systemd EnvironmentFile. Always queue mode: one turn at a time per agent."""
    L = [f"BUZZ_RELAY_URL={relay_of(cfg)}", f"BUZZ_PRIVATE_KEY={key}",
         f"BUZZ_ACP_AGENT_COMMAND={CFG.agents}/{name}-launch",
         "BUZZ_ACP_AGENT_ARGS=" + ("acp" if cfg["harness"] == "opencode" else ""),
         f"BUZZ_ACP_AGENT_OWNER={st.get('owner') or ''}",
         f"BUZZ_ACP_SYSTEM_PROMPT_FILE={CFG.prompts}/{name}.md",
         "BUZZ_ACP_SUBSCRIBE=mentions", "BUZZ_ACP_DEDUP=queue",
         "BUZZ_ACP_MULTIPLE_EVENT_HANDLING=queue",
         f"BUZZ_ACP_RESPOND_TO={cfg.get('respond_to', 'owner-only')}"]
    if cfg.get("respond_to_allowlist"):
        L.append("BUZZ_ACP_RESPOND_TO_ALLOWLIST=" + ",".join(cfg["respond_to_allowlist"]))
    if cfg.get("model") and cfg["harness"] == "opencode":
        L.append(f"BUZZ_ACP_MODEL={cfg['model']}")
    if cfg.get("effort_level"):
        L.append(f"BUZZ_ACP_EFFORT_LEVEL={cfg['effort_level']}")
    if cfg.get("session_policy"):
        L.append(f"BUZZ_ACP_SESSION_POLICY={cfg['session_policy']}")
    if cfg.get("parallelism"):
        L.append(f"BUZZ_ACP_AGENTS={cfg['parallelism']}")
    L.append(f"PATH={CFG.agent_path}")
    L.append(f"BUZZ_ACP_IDLE_TIMEOUT={CFG.idle_timeout}")
    for k, v in sorted(cfg.get("env_vars", {}).items()):
        L.append(f"{k}={env_quote(v)}")
    tag = CFG.secrets / f"{name}.authtag"
    if tag.exists():
        L += ["", f"BUZZ_AUTH_TAG={tag.read_text().strip()}"]
    return "\n".join(L) + "\n"


def load_state(pub):
    if not HEX64.match(pub or ""):
        raise ApiError(400, "bad pubkey")
    for f in CFG.state.glob("*.json"):
        st = json.loads(f.read_text())
        if st["pubkey"] == pub:
            return st
    raise ApiError(404, "no such agent")


def save_state(st):
    write_file(CFG.state / f"{st['name']}.json", json.dumps(st, indent=1))


def write_agent_files(st, cfg):
    name = st["name"]
    key = (CFG.secrets / f"{name}.key").read_text().strip()
    write_file(CFG.prompts / f"{name}.md", cfg.get("system_prompt") or
               f"You are {name}, an agent on this Buzz relay. Your role is being defined by your owner.\n")
    write_file(CFG.agents / f"{name}-launch", launcher_text(name, cfg["harness"], st["workdir"], cfg.get("model")), 0o755)
    write_file(CFG.agents / f"{name}.env", render_env(name, st, key, cfg))
    write_file(CFG.units_dir / f"{CFG.unit(name)}.d" / "override.conf",
               f"[Service]\nWorkingDirectory={st['workdir']}\n", 0o644)


# ------------------------------------------------------------------ who is asking
ADMIN = {"kind": "admin", "pub": None}


def by(who):
    return who["pub"] if who["kind"] == "user" else "admin"


def check_access(st, who):
    """A person with a personal token reaches only the agents they created or own. Answers 404, not 403, so
    other people's agent names are not revealed. The admin token reaches everything."""
    if who["kind"] == "admin":
        return st
    if who["pub"] not in (st.get("creator"), st.get("owner")):
        raise ApiError(404, "no such agent")
    return st


# ------------------------------------------------------------------ operations
def gc_unactivated():
    for f in CFG.state.glob("*.json"):
        st = json.loads(f.read_text())
        if st["status"] == "provisioned" and time.time() - st["created"] > CFG.ttl:
            try:
                destroy(st)
                audit("gc", name=st["name"])
            except Exception as e:  # never let GC break a request
                audit("gc_error", name=st["name"], error=str(e))


def provision(body, who=ADMIN):
    gc_unactivated()
    cfg = validate_config(body, creating=True)
    name = cfg["name"]
    relay, new_relay = check_relay(CFG.relay_url if body.get("relay_url") is None else body["relay_url"])
    cfg["relay_url"] = relay  # stored with the agent: later config changes and edits never move it
    if (CFG.agents / f"{name}.env").exists() or (CFG.state / f"{name}.json").exists():
        raise ApiError(409, "an agent with that name already exists")
    workdir, is_new = resolve_folder(name, body.get("folder"))
    cfg.setdefault("respond_to", "owner-only")
    key = pysecrets.token_hex(32)
    pub = pubkey_of(key)
    if is_new:
        workdir.mkdir(parents=True, exist_ok=True)
    st = {"name": name, "pubkey": pub, "owner": None, "creator": who["pub"], "status": "provisioned",
          "created": int(time.time()),
          "workdir": str(workdir), "workdir_created": is_new,
          "config": {k: v for k, v in cfg.items() if k != "env_vars"},
          "env_names": sorted(cfg.get("env_vars", {})),
          "secret_env": cfg.get("env_vars", {})}  # state files are mode 600 so edits can re-render the env file
    write_file(CFG.secrets / f"{name}.key", key)
    write_file(CFG.secrets / f"{name}.pub", pub)
    save_state(st)
    write_agent_files(st, {**cfg, "env_vars": st["secret_env"]})
    if new_relay:
        audit("new_relay", relay=relay, name=name)
    audit("provision", name=name, pubkey=pub, harness=cfg["harness"], relay=relay, env_names=st["env_names"], by=by(who))
    return {"pubkey": pub, "name": name, "workdir": str(workdir)}


def activate(body, who=ADMIN):
    pub = body.get("pubkey")
    st = check_access(load_state(pub), who)
    if st["status"] != "provisioned":
        raise ApiError(409, f"agent is {st['status']}")
    owner = verify_auth_tag(body.get("auth"), pub, allowed_signers())
    if who["kind"] == "user" and owner != who["pub"]:
        raise ApiError(403, "your token can only activate agents owned by you")
    name = st["name"]
    write_file(CFG.secrets / f"{name}.authtag", json.dumps(body["auth"], separators=(",", ":")))
    st["owner"], st["status"] = owner, "active"
    save_state(st)
    write_agent_files(st, {**st["config"], "env_vars": st.get("secret_env", {})})
    systemctl("daemon-reload")
    rc = systemctl("enable", "--now", CFG.unit(name))
    audit("activate", name=name, pubkey=pub, owner=owner, systemctl_rc=rc, by=by(who))
    publish_profile(st)
    return {"ok": True, "name": name}


def publish_profile(st):
    """Self-signed kind:0 profile carrying the auth tag, so the app lists the agent as the owner's."""
    if not CFG.profile_publisher:
        return
    cfg, name = st["config"], st["name"]
    cmd = [str(x) for x in CFG.profile_publisher] + [
        "--relay", relay_of(cfg), "--authtag-file", str(CFG.secrets / f"{name}.authtag"),
        "--name", cfg.get("display_name") or name, "--about", cfg.get("description", "")]
    if cfg.get("avatar_url"):
        cmd += ["--picture", cfg["avatar_url"]]
    env = {**os.environ, "BUZZ_AGENT_SEC": (CFG.secrets / f"{name}.key").read_text().strip()}
    try:
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60, cwd=CFG.profile_cwd)
        audit("profile", name=name, rc=r.returncode)
    except Exception as e:
        audit("profile", name=name, rc=-1, error=type(e).__name__)


def info():
    """What a client needs to fill in its form and to check that its token works. Needs the token."""
    return {"name": "buzz-beacon-agent-plugin", "version": VERSION, "host_name": CFG.host_name,
            "relay_url": CFG.relay_url, "allow_any_relay": CFG.allow_any_relay,
            "accepted_relays": accepted_relays(), "harnesses": list(HARNESSES),
            "folder_roots": [str(r) for r in CFG.roots], "new_folder_root": str(CFG.new_folder_root),
            "new_folder_template": str(CFG.new_folder_root / "<name>")}


def public_view(st):
    return {"name": st["name"], "pubkey": st["pubkey"], "owner": st["owner"], "status": st["status"],
            "folder": st["workdir"], "config": dict(st["config"]),
            "env_vars": {k: {"set": True} for k in st.get("secret_env", {})}}


def edit(pub, body, who=ADMIN):
    st = check_access(load_state(pub), who)
    cfg_in = validate_config(body, creating=False)
    cfg = dict(st["config"])
    env_vars = dict(st.get("secret_env", {}))
    for k, v in cfg_in.items():
        if k == "env_vars":
            env_vars.update(v)  # omit = keep, send = replace
        else:
            cfg[k] = v
    if cfg.get("respond_to") == "allowlist" and not cfg.get("respond_to_allowlist"):
        raise ApiError(400, "allowlist mode needs at least one pubkey")
    st["config"], st["secret_env"], st["env_names"] = cfg, env_vars, sorted(env_vars)
    save_state(st)
    write_agent_files(st, {**cfg, "env_vars": env_vars})
    restarted = False
    if st["status"] == "active" and cfg.get("auto_restart_on_config_change", True):
        systemctl("daemon-reload")
        systemctl("restart", CFG.unit(st["name"]))
        restarted = True
    if st["status"] == "active" and {"display_name", "description", "avatar_url"} & set(cfg_in):
        publish_profile(st)
    audit("edit", name=st["name"], fields=sorted(cfg_in), env_names=st["env_names"], restarted=restarted, by=by(who))
    return {"ok": True, "restarted": restarted}


def destroy(st):
    name = st["name"]
    systemctl("disable", "--now", CFG.unit(name))
    for p in (CFG.agents / f"{name}.env", CFG.agents / f"{name}-launch", CFG.prompts / f"{name}.md",
              CFG.secrets / f"{name}.key", CFG.secrets / f"{name}.pub", CFG.secrets / f"{name}.authtag",
              CFG.state / f"{name}.json"):
        p.unlink(missing_ok=True)
    shutil.rmtree(CFG.units_dir / f"{CFG.unit(name)}.d", ignore_errors=True)
    systemctl("daemon-reload")
    # the agent's folder is always kept


def delete(pub, who=ADMIN):
    st = check_access(load_state(pub), who)
    destroy(st)
    audit("delete", name=st["name"], pubkey=pub, by=by(who))
    return {"ok": True, "folder_kept": st["workdir"]}


# ------------------------------------------------------------------ http
ARTIFACT_PATH = "/plugin/agent-host.json"


class RateLimit:
    """Sliding window per client address; the public /plugin/ routes only."""

    def __init__(self, n=60, secs=60):
        self.n, self.secs, self.hits, self.lock = n, secs, {}, threading.Lock()

    def allow(self, who):
        now = time.monotonic()
        with self.lock:
            if len(self.hits) > 1000:
                self.hits = {k: v for k, v in self.hits.items() if v and now - v[-1] < self.secs}
            h = [t for t in self.hits.get(who, []) if now - t < self.secs]
            ok = len(h) < self.n
            if ok:
                h.append(now)
            self.hits[who] = h
            return ok


PLUGIN_LIMIT = RateLimit()
ENROLL_START_LIMIT = RateLimit(10, 600)  # per client address
ENROLL_POLL_LIMIT = RateLimit(120, 60)


def plugin_page(b):
    """The /plugin/ web page. Every value is escaped; nothing on it is secret."""
    e = html.escape
    base = b["origin"]
    url = base + ARTIFACT_PATH
    link = "buzz://plugin-install/?url=" + quote(url, safe="") + "&sha256=" + b["sha256"] + "&id=" + quote(b["id"], safe="")
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(b["label"])} agents: Buzz plugin</title>
<style>body{{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem}}code{{background:#eee;padding:.1em .3em;word-break:break-all}}</style>
</head><body>
<h1>{e(b["label"])} agents</h1>
<p>A Buzz Desktop plugin. It adds an agent type, <b>{e(b["label"])}</b>, whose agents run on this server instead of on your laptop.
The plugin talks only to <code>{e(base)}</code>. To use it you need to be allowed by whoever runs this server (nothing secret is on this page).</p>
<h2>Install</h2>
<ol>
<li>Open this link on a computer with Buzz Desktop: <a href="{e(link)}">Install the plugin in Buzz</a>. Buzz shows what the plugin may do (call {e(base)}) and asks you to approve.</li>
<li>If the link does not open Buzz, use Buzz's plugin settings to install from a URL, with the values below.</li>
<li>In Buzz open Settings, find <b>{e(b["label"])} agents</b> and press <b>Connect</b>. It shows a short code: send it in a direct message to the bot it names, inside Buzz. Buzz proves it is you; the plugin then saves your own token by itself. (If the person who runs this server gave you a token instead, paste it there.)</li>
<li>Create an agent: New agent, Harness, <b>{e(b["label"])}</b>.</li>
</ol>
<h2>Values</h2>
<ul>
<li>URL: <code>{e(url)}</code></li>
<li>SHA-256: <code>{e(b["sha256"])}</code></li>
<li>Plugin id: <code>{e(b["id"])}</code></li>
</ul>
<p>The hash changes whenever the plugin changes; Buzz installs the file only if it matches. Read the code first if you like:
<a href="{e(base)}/plugin/plugin.js">plugin.js</a>, <a href="{e(base)}/plugin/manifest.json">manifest.json</a>.</p>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "buzz-beacon-agent-plugin"

    def log_message(self, *a):
        pass

    def send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_raw(self, code, data, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(data)

    def serve_plugin(self, path):
        """Public, read-only, no secrets: the plugin built for public_origin. Never reads the token or any state."""
        if not PLUGIN_LIMIT.allow(self.client_address[0]):
            return self.send(429, {"error": "too many requests, try again in a minute"})
        if not CFG.public_origin:
            return self.send(404, {"error": "this server does not publish its plugin: set public_origin in the config "
                                            "(or build one with scripts/build_plugin.py)"})
        b = plugin_build.build(CFG.public_origin, CFG.plugin_label or CFG.host_name)
        if path in ("/plugin", "/plugin/"):
            return self.send_raw(200, plugin_page(b).encode(), "text/html; charset=utf-8")
        if path == ARTIFACT_PATH:
            return self.send_raw(200, b["artifact"], "application/json")
        if path == "/plugin/manifest.json":
            return self.send_raw(200, b["manifest"], "application/json")
        if path == "/plugin/plugin.js":
            return self.send_raw(200, b["plugin_js"], "text/javascript; charset=utf-8")
        return self.send(404, {"error": "not found"})

    def who(self):
        """The caller: the admin (shared token), a person (personal token), or None."""
        got = self.headers.get("Authorization", "")
        if not got.startswith("Bearer "):
            return None
        tok = got[7:]
        want = CFG.token_file.read_text().strip() if CFG.shared_token and CFG.token_file.exists() else ""
        if want and hmac.compare_digest(tok, want):
            return ADMIN
        pub = users().find(tok)
        return {"kind": "user", "pub": pub} if pub else None

    def enroll_route(self, method, path):
        """Public Connect endpoints: no token (the person has none yet), rate limited per client address."""
        if ENROLLER is None:
            return self.send(404, {"error": "this host has no enrolment bot; use the token you were given"})
        who = self.client_address[0]
        if method == "POST" and path == "/enroll/start":
            if not ENROLL_START_LIMIT.allow(who):
                return self.send(429, {"error": "too many attempts, try again later"})
            return self.send(200, ENROLLER.start())
        m = re.match(r"^/enroll/([A-Za-z0-9_-]{16,32})$", path)
        if method == "GET" and m:
            if not ENROLL_POLL_LIMIT.allow(who):
                return self.send(429, {"error": "too many requests"})
            return self.send(200, ENROLLER.poll(m.group(1)))
        return self.send(404, {"error": "not found"})

    def handle_any(self, method):
        try:
            path = self.path.split("?")[0]
            if method == "GET" and path == "/health":
                return self.send(200, {"ok": True})
            if method == "GET" and (path == "/plugin" or path.startswith("/plugin/")):
                return self.serve_plugin(path)
            if path.startswith("/enroll/"):
                return self.enroll_route(method, path)
            who = self.who()
            if who is None:
                raise ApiError(401, "bad or missing bearer token")
            body = {}
            if method in ("POST", "PUT"):
                n = int(self.headers.get("Content-Length") or 0)
                if n > MAX_BODY:
                    raise ApiError(413, "body too large")
                try:
                    body = json.loads(self.rfile.read(n) or b"{}")
                except ValueError:
                    raise ApiError(400, "invalid JSON")
                if not isinstance(body, dict):
                    raise ApiError(400, "body must be an object")
            m = re.match(r"^/agent/([0-9a-f]{64})$", path)
            if method == "GET" and path == "/info":
                return self.send(200, info())
            if method == "GET" and path == "/relays":
                return self.send(200, relays_view())
            if method == "POST" and path == "/provision":
                return self.send(200, provision(body, who))
            if method == "POST" and path == "/activate":
                return self.send(200, activate(body, who))
            if m and method == "GET":
                return self.send(200, public_view(check_access(load_state(m.group(1)), who)))
            if m and method == "PUT":
                return self.send(200, edit(m.group(1), body, who))
            if m and method == "DELETE":
                return self.send(200, delete(m.group(1), who))
            raise ApiError(404, "not found")
        except (ApiError, enroll.EnrollError) as e:
            self.send(e.code, {"error": e.msg})
        except Exception as e:
            audit("error", path=self.path, error=type(e).__name__)
            self.send(500, {"error": "internal error"})

    def do_GET(self):
        self.handle_any("GET")

    def do_POST(self):
        self.handle_any("POST")

    def do_PUT(self):
        self.handle_any("PUT")

    def do_DELETE(self):
        self.handle_any("DELETE")


def init_dirs(quiet=False):
    for d in (CFG.agents, CFG.secrets, CFG.prompts, CFG.state):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o700)
    if quiet:
        if CFG.shared_token and not CFG.token_file.exists():
            write_file(CFG.token_file, pysecrets.token_hex(24) + "\n")
    elif not CFG.shared_token:
        print("shared token is off (shared_token: false): only personal tokens work")
    elif not CFG.token_file.exists():
        write_file(CFG.token_file, pysecrets.token_hex(24) + "\n")
        print(f"created token: {CFG.token_file} (the admin token; people should use Connect instead)")
    else:
        print(f"token exists: {CFG.token_file}")


# ------------------------------------------------------------------ enrolment bot setup
def enroller_files():
    return CFG.secrets / "enroller.key", CFG.secrets / "enroller.authtag"


def build_enroller():
    """The enrolment bot, or None when it is off or not set up yet (then /enroll/ answers 404)."""
    c = CFG.enroller_cfg
    if not c.get("enabled"):
        return None
    key_f, tag_f = enroller_files()
    if not (key_f.exists() and tag_f.exists()):
        print("enroller: enabled but not set up; run --enroller-init and --enroller-mint (docs/ENROLLMENT.md)", file=sys.stderr)
        return None
    key = key_f.read_text().strip()
    bot = enroll.BuzzCli(c.get("buzz_bin") or "buzz", CFG.relay_url, key, tag_f.read_text().strip())
    e = enroll.Enroller(users(), bot, pubkey_of(key), lambda: CFG.owners, schnorr_verify, CFG.host_name,
                        c.get("name") or "Enroller")
    e.audit = audit
    return e


def enroller_cli(args):
    key_f, tag_f = enroller_files()
    if args.enroller_init:
        if not key_f.exists():
            write_file(key_f, enroll.new_key() + "\n")
        pub = pubkey_of(key_f.read_text().strip())
        print(f"enrolment bot key: {key_f}\nbot public key: {pub}\nbot npub:       {enroll.to_npub(pub)}\n"
              "Next: mint its auth tag from an owner key (echo OWNER_SECRET_HEX | agent_host.py --config ... --enroller-mint),\n"
              "then --enroller-profile and --enroller-check. See docs/ENROLLMENT.md.")
    elif args.enroller_mint:
        if not key_f.exists():
            sys.exit("run --enroller-init first")
        try:
            owner_sk = enroll.to_hex_secret(sys.stdin.readline())
        except ValueError:
            sys.exit("the owner secret key must arrive on stdin as 64 hex characters or an nsec1...")
        owner = pubkey_of(owner_sk)
        if owner not in CFG.owners:
            sys.exit("that key is not one of this host's owners; the relay would not admit the bot for a stranger")
        bot_pub = pubkey_of(key_f.read_text().strip())
        sig = schnorr_sign(auth_message(bot_pub, ""), owner_sk).hex()
        write_file(tag_f, json.dumps(["auth", owner, "", sig], separators=(",", ":")) + "\n")
        print(f"auth tag written: {tag_f} (signed by {owner[:12]}...)")
    else:
        e = build_enroller_forced()
        if args.enroller_profile:
            e.bot.set_profile(CFG.enroller_cfg.get("name") or "Enroller",
                              f"Pairing bot for the {CFG.host_name} agent host. DM it the code the Buzz plugin shows you.")
            print("profile set")
        else:
            e.bot.ping()
            print(f"ok: the bot is admitted to {CFG.relay_url} and can read its channels")


def build_enroller_forced():
    CFG.enroller_cfg["enabled"] = True
    e = build_enroller()
    if e is None:
        sys.exit("the bot is not set up: run --enroller-init and --enroller-mint first")
    return e


def users_cli(args):
    u = users()
    if args.add_user:
        try:
            rec = u.add(args.add_user, args.name)
        except ValueError as e:
            sys.exit(f"error: {e}")
        print(f"added {rec['name']} ({enroll.to_hex_pub(args.add_user)})")
    elif args.revoke_user:
        try:
            ok = u.revoke(args.revoke_user)
        except ValueError as e:
            sys.exit(f"error: {e}")
        print("revoked: their personal tokens stopped working" if ok else "no such person on the guest list")
    else:
        rows = u.rows()
        for r in rows:
            print(f"{r['status']:8} {r['name'] or '-':20} {r['npub']}  tokens={r['tokens']} last_used="
                  f"{time.strftime('%Y-%m-%d %H:%M', time.localtime(r['last_used'])) if r['last_used'] else 'never'}")
        if not rows:
            print("the guest list is empty (owners in the config always count)")


def load_config(path):
    raw = json.loads(Path(path).read_text()) if path else {}
    return Cfg(raw)


def main(argv=None):
    global CFG
    ap = argparse.ArgumentParser(description="buzz-beacon-agent-plugin")
    ap.add_argument("--config", default=os.environ.get("AGENT_HOST_CONFIG"), help="path to config.json")
    ap.add_argument("--init", action="store_true", help="create the data folders and a token, then exit")
    ap.add_argument("--add-user", metavar="KEY", help="put a person (npub or hex) on the guest list, then exit")
    ap.add_argument("--name", help="their name, for --add-user")
    ap.add_argument("--list-users", action="store_true", help="show the guest list, then exit")
    ap.add_argument("--revoke-user", metavar="KEY", help="remove a person; their personal tokens stop working, then exit")
    ap.add_argument("--enroller-init", action="store_true", help="create the enrolment bot's key, then exit")
    ap.add_argument("--enroller-mint", action="store_true", help="sign the bot's auth tag; owner secret on stdin, then exit")
    ap.add_argument("--enroller-profile", action="store_true", help="publish the bot's name so people can find it, then exit")
    ap.add_argument("--enroller-check", action="store_true", help="check the bot can reach the relay, then exit")
    args = ap.parse_args(argv)
    CFG = load_config(args.config)
    init_dirs(quiet=bool(args.add_user or args.revoke_user or args.list_users or args.enroller_init
                         or args.enroller_mint or args.enroller_profile or args.enroller_check))
    if args.init:
        return
    if args.add_user or args.revoke_user or args.list_users:
        return users_cli(args)
    if args.enroller_init or args.enroller_mint or args.enroller_profile or args.enroller_check:
        return enroller_cli(args)
    if not CFG.owners and not CFG.owners_file:
        sys.exit("config: 'owners' is empty (and no owners_file). Add your 64-character hex public key; nobody could activate an agent.")
    global ENROLLER
    ENROLLER = build_enroller()
    print(f"enrolment bot: {'on, ' + enroll.to_npub(ENROLLER.bot_pub) if ENROLLER else 'off'}", flush=True)
    print(f"buzz-beacon-agent-plugin on {CFG.listen_host}:{CFG.listen_port} (data: {CFG.base})", flush=True)
    ThreadingHTTPServer((CFG.listen_host, CFG.listen_port), Handler).serve_forever()


if __name__ == "__main__":
    main()
