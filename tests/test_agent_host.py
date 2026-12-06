"""End-to-end tests for server/agent_host.py. No systemd, no network: the service runs in a thread against a
temporary folder with use_systemd=false. Run:  python3 -m unittest discover tests"""
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "server"))
import agent_host as ah  # noqa: E402

TOKEN = "test-token-123"


def schnorr_sign(msg32: bytes, secret_hex: str) -> bytes:
    """BIP-340 signing, only so the tests can play the part of the owner's app."""
    d = int(secret_hex, 16)
    P = ah._mul(ah._G, d)
    if P[1] % 2:
        d = ah._N - d
    px = P[0].to_bytes(32, "big")
    k = int.from_bytes(secrets.token_bytes(32), "big") % (ah._N - 1) + 1
    R = ah._mul(ah._G, k)
    if R[1] % 2:
        k = ah._N - k
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(ah._tagged("BIP0340/challenge", rx + px + msg32), "big") % ah._N
    return rx + ((k + e * d) % ah._N).to_bytes(32, "big")


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="agent-host-test-")).resolve()
        cls.owner_sk = secrets.token_hex(32)
        cls.owner_pk = ah.pubkey_of(cls.owner_sk)
        (cls.tmp / "projects" / "ok").mkdir(parents=True)
        (cls.tmp / "projects" / "taken").mkdir()
        (cls.tmp / "outside").mkdir()
        os.symlink(cls.tmp / "outside", cls.tmp / "projects" / "escape")
        units = cls.tmp / "units"
        (units / "buzz-agent@x.service.d").mkdir(parents=True)
        (units / "buzz-agent@x.service.d" / "override.conf").write_text(
            f"[Service]\nWorkingDirectory={cls.tmp / 'projects' / 'taken'}\n")
        ah.CFG = ah.Cfg({
            "base_dir": str(cls.tmp / "data"), "relay_url": "wss://relay.test", "owners": [cls.owner_pk],
            "folder_roots": [str(cls.tmp / "projects")], "new_folder_root": str(cls.tmp / "projects"),
            "use_systemd": False, "systemd_user_dir": str(units), "agent_path": "/usr/bin:/bin",
            "opencode_bin": "/opt/opencode/bin/opencode"})
        ah.init_dirs()
        ah.CFG.token_file.write_text(TOKEN + "\n")
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), ah.Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def api(self, method, path, body=None, token=TOKEN):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, json.load(e)

    def auth_for(self, agent_pub, sk=None, cond=""):
        sk = sk or self.owner_sk
        sig = schnorr_sign(ah.auth_message(agent_pub, cond), sk).hex()
        return ["auth", ah.pubkey_of(sk), cond, sig]


class CryptoTests(unittest.TestCase):
    def test_bip340_vector_0(self):  # official BIP-340 test vector 0
        sk = "0000000000000000000000000000000000000000000000000000000000000003"
        pk = bytes.fromhex("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
        msg = bytes(32)
        sig = bytes.fromhex("E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
                            "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")
        self.assertEqual(ah.pubkey_of(sk).upper(), pk.hex().upper())
        self.assertTrue(ah.schnorr_verify(pk, msg, sig))
        self.assertFalse(ah.schnorr_verify(pk, msg, sig[:-1] + b"\x00"))

    def test_sign_then_verify_roundtrip(self):
        sk = secrets.token_hex(32)
        m = secrets.token_bytes(32)
        self.assertTrue(ah.schnorr_verify(bytes.fromhex(ah.pubkey_of(sk)), m, schnorr_sign(m, sk)))


class ProvisionTests(Base):
    def test_00_token_is_required(self):
        self.assertEqual(self.api("GET", "/agent/" + "0" * 64, token="wrong")[0], 401)
        self.assertEqual(self.api("GET", "/health", token="wrong")[0], 200)

    def test_info_needs_the_token_and_describes_the_host(self):
        self.assertEqual(self.api("GET", "/info", token="wrong")[0], 401)
        code, out = self.api("GET", "/info")
        self.assertEqual(code, 200)
        self.assertEqual(out["relay_url"], "wss://relay.test")
        self.assertEqual(out["harnesses"], ["opencode", "codex", "claude"])
        self.assertEqual(out["folder_roots"], [str(self.tmp / "projects")])
        self.assertEqual(out["new_folder_template"], str(self.tmp / "projects" / "<name>"))
        self.assertNotIn(ah.CFG.token_file.read_text().strip(), json.dumps(out))

    def test_validation(self):
        bad = [({"name": "Bad Name", "harness": "codex"}, "name must match"),
               ({"name": "t1", "harness": "goose"}, "harness must be"),
               ({"name": "t1", "harness": "codex", "name_pool": ["a"]}, "name_pool"),
               ({"name": "t1", "harness": "codex", "bogus": 1}, "unsupported"),
               ({"name": "t1", "harness": "codex", "display_name": "x\ny"}, "display_name")]
        for body, msg in bad:
            code, out = self.api("POST", "/provision", body)
            self.assertEqual(code, 400, body)
            self.assertIn(msg, out["error"])

    def test_env_var_blocklist_and_values(self):
        for k, v in (("BUZZ_AUTH_TAG", "x"), ("LD_PRELOAD", "x"), ("HOME", "x"), ("PATH", "x"), ("A", "line\nbreak")):
            code, _ = self.api("POST", "/provision", {"name": "t1", "harness": "codex", "env_vars": {k: v}})
            self.assertEqual(code, 400, k)

    def test_folder_guards(self):
        p = self.tmp / "projects"
        cases = [(p / "escape", 403), (f"{p}/../..", 400), (p / "taken", 409), (p, 403), ("/etc", 403), ("foo", 400)]
        for path, want in cases:
            code, out = self.api("POST", "/provision", {"name": "t1", "harness": "codex",
                                                        "folder": {"mode": "existing", "path": str(path)}})
            self.assertEqual(code, want, (path, out))

    def test_full_lifecycle(self):
        secrets_in = {"Q1": 'has "double" quotes', "Q2": "dollar $HOME and ${X}", "Q3": r"back\slash \n literal",
                      "Q4": "single 'quote'", "Q5": "hash # and = sign; semi"}
        code, out = self.api("POST", "/provision", {
            "name": "life", "harness": "claude", "model": "opus", "description": "d", "system_prompt": "You are life.\n",
            "respond_to": "allowlist", "respond_to_allowlist": ["a" * 64], "session_policy": "thread", "parallelism": 3,
            "env_vars": secrets_in, "folder": {"mode": "existing", "path": str(self.tmp / "projects" / "ok")}})
        self.assertEqual(code, 200, out)
        pub = out["pubkey"]
        self.assertEqual(self.api("POST", "/provision", {"name": "life", "harness": "codex"})[0], 409)

        code, view = self.api("GET", f"/agent/{pub}")
        self.assertEqual(code, 200)
        self.assertNotIn("double", json.dumps(view))  # secret values are never returned
        self.assertEqual(view["env_vars"]["Q1"], {"set": True})

        # activation needs the owner's signature
        self.assertEqual(self.api("POST", "/activate", {"pubkey": pub})[0], 400)
        tampered = self.auth_for(pub)
        tampered[3] = tampered[3][:-1] + ("0" if tampered[3][-1] != "0" else "1")
        self.assertEqual(self.api("POST", "/activate", {"pubkey": pub, "auth": tampered})[0], 403)
        stranger = secrets.token_hex(32)
        self.assertEqual(self.api("POST", "/activate", {"pubkey": pub, "auth": self.auth_for(pub, sk=stranger)})[0], 403)
        wrong_agent = self.auth_for("b" * 64)
        self.assertEqual(self.api("POST", "/activate", {"pubkey": pub, "auth": wrong_agent})[0], 403)
        self.assertEqual(self.api("POST", "/activate", {"pubkey": pub, "auth": self.auth_for(pub)})[0], 200)
        self.assertEqual(self.api("POST", "/activate", {"pubkey": pub, "auth": self.auth_for(pub)})[0], 409)

        env = (ah.CFG.agents / "life.env").read_text()
        self.assertIn("BUZZ_ACP_MULTIPLE_EVENT_HANDLING=queue", env)
        self.assertIn(f"BUZZ_ACP_AGENT_OWNER={self.owner_pk}", env)
        self.assertIn("BUZZ_AUTH_TAG=", env)
        parsed = {}
        for line in env.splitlines():
            m = re.match(r"^(Q\d)=(.*)$", line)
            if m:
                v = m.group(2)
                parsed[m.group(1)] = re.sub(r'\\(["\\])', r"\1", v[1:-1])
        self.assertEqual(parsed, secrets_in)  # the systemd quoting round-trips
        for f in (ah.CFG.agents / "life.env", ah.CFG.secrets / "life.key", ah.CFG.state / "life.json"):
            self.assertEqual(f.stat().st_mode & 0o777, 0o600, f)
        self.assertIn("exec 'npx'", (ah.CFG.agents / "life-launch").read_text())

        code, out = self.api("PUT", f"/agent/{pub}", {"model": "sonnet", "display_name": "Life", "env_vars": {"Q1": "changed"}})
        self.assertEqual(code, 200)
        env = (ah.CFG.agents / "life.env").read_text()
        self.assertIn('Q1="changed"', env)
        self.assertIn('Q2="dollar', env)  # omitted values are kept
        self.assertIn("ANTHROPIC_MODEL='sonnet'", (ah.CFG.agents / "life-launch").read_text())
        self.assertEqual(self.api("PUT", f"/agent/{pub}", {"env_vars": {"BUZZ_X": "1"}})[0], 400)
        self.assertEqual(self.api("PUT", f"/agent/{pub}", {"name": "x"})[0], 400)

        code, out = self.api("DELETE", f"/agent/{pub}")
        self.assertEqual(code, 200)
        self.assertTrue((self.tmp / "projects" / "ok").is_dir())  # the folder is kept
        self.assertFalse((ah.CFG.agents / "life.env").exists())
        self.assertFalse((ah.CFG.secrets / "life.key").exists())
        self.assertEqual(self.api("GET", f"/agent/{pub}")[0], 404)
        audit = ah.CFG.audit_path.read_text()
        self.assertNotIn("double", audit)
        self.assertIn('"env_names"', audit)

    def test_new_folder_and_harness_launchers(self):
        for harness, needle in (("opencode", "exec '/opt/opencode/bin/opencode'"), ("codex", "codex-acp")):
            name = f"h-{harness}"
            code, out = self.api("POST", "/provision", {"name": name, "harness": harness, "model": "m1"})
            self.assertEqual(code, 200, out)
            self.assertTrue((self.tmp / "projects" / name).is_dir())
            self.assertIn(needle, (ah.CFG.agents / f"{name}-launch").read_text())
            self.api("DELETE", f"/agent/{out['pubkey']}")

    def test_unactivated_agents_are_collected(self):
        self.api("POST", "/provision", {"name": "stale", "harness": "codex"})
        st = json.loads((ah.CFG.state / "stale.json").read_text())
        st["created"] -= 10 * 24 * 3600
        (ah.CFG.state / "stale.json").write_text(json.dumps(st))
        code, trig = self.api("POST", "/provision", {"name": "trigger", "harness": "codex"})  # any provision sweeps
        self.assertFalse((ah.CFG.state / "stale.json").exists())
        self.assertTrue((self.tmp / "projects" / "stale").is_dir())  # the folder is kept
        shutil.rmtree(self.tmp / "projects" / "stale", ignore_errors=True)
        self.api("DELETE", f"/agent/{trig['pubkey']}")


class RelayTests(Base):
    """relay_url at /provision, the safe-relay rules, /relays and the host_name / allow_any_relay switches.
    No DNS: the resolver and the NIP-11 fetch are replaced by fakes."""
    DNS = {"community.example": ["203.0.113.7"], "other.example": ["203.0.113.8"], "extra.example": ["203.0.113.9"],
           "relay.test": ["203.0.113.1"], "evil.example": ["127.0.0.1"], "linklocal.example": ["169.254.1.1"],
           "v6loop.example": ["::1"], "mixed.example": ["203.0.113.5", "127.0.0.1"]}

    def setUp(self):
        self._saved = (ah.CFG.allow_any_relay, ah.CFG.extra_relays, ah.CFG.host_name, ah.resolve_host, ah.fetch_nip11_name)
        ah.CFG.allow_any_relay, ah.CFG.extra_relays = True, []
        self.lookups = []

        def fake_resolve(host):
            self.lookups.append(host)
            if host not in self.DNS:
                raise ah.socket.gaierror("no such host")
            return self.DNS[host]
        ah.resolve_host = fake_resolve
        ah.fetch_nip11_name = lambda url: {"wss://community.example": "Community One"}.get(url)
        ah._NIP11.clear()
        ah.CFG.deny_file.unlink(missing_ok=True)
        self.made = []

    def tearDown(self):
        for pub in self.made:
            self.api("DELETE", f"/agent/{pub}")
        (ah.CFG.allow_any_relay, ah.CFG.extra_relays, ah.CFG.host_name, ah.resolve_host, ah.fetch_nip11_name) = self._saved
        ah.CFG.deny_file.unlink(missing_ok=True)

    def make(self, name, relay="unset", **kw):
        body = {"name": name, "harness": "codex", **kw}
        if relay != "unset":
            body["relay_url"] = relay
        code, out = self.api("POST", "/provision", body)
        if code == 200:
            self.made.append(out["pubkey"])
        return code, out

    def audit_events(self, event):
        if not ah.CFG.audit_path.exists():
            return []
        rows = [json.loads(x) for x in ah.CFG.audit_path.read_text().splitlines()]
        return [r for r in rows if r["event"] == event]

    def env_of(self, name):
        return (ah.CFG.agents / f"{name}.env").read_text()

    def test_default_relay_when_none_given(self):
        code, out = self.make("rl-default")
        self.assertEqual(code, 200, out)
        self.assertIn("BUZZ_RELAY_URL=wss://relay.test\n", self.env_of("rl-default"))
        self.assertEqual(self.lookups, [])  # the default relay is never resolved

    def test_other_relay_accepted_and_written_to_env(self):
        code, out = self.make("rl-other", "wss://community.example")
        self.assertEqual(code, 200, out)
        env = self.env_of("rl-other")
        self.assertIn("BUZZ_RELAY_URL=wss://community.example\n", env)
        self.assertNotIn("wss://relay.test", env)

    def test_relay_is_normalised(self):
        for i, raw in enumerate(("WSS://Community.Example/", "wss://community.example///", "wss://COMMUNITY.example:443")):
            code, out = self.make(f"rl-norm{i}", raw)
            self.assertEqual(code, 200, (raw, out))
            want = "wss://community.example:443" if ":443" in raw else "wss://community.example"
            self.assertIn(f"BUZZ_RELAY_URL={want}\n", self.env_of(f"rl-norm{i}"))
            code, view = self.api("GET", f"/agent/{out['pubkey']}")
            self.assertEqual(view["config"]["relay_url"], want)

    def test_unsafe_relays_are_rejected(self):
        bad = {
            "not a string": 42, "list": ["wss://community.example"], "ws not wss": "ws://community.example",
            "https": "https://community.example", "bare host": "community.example", "empty": "",
            "ipv4": "wss://203.0.113.7", "ipv4 port": "wss://203.0.113.7:7777", "loopback ip": "wss://127.0.0.1",
            "decimal ip": "wss://2130706433", "ipv6": "wss://[::1]", "localhost": "wss://localhost",
            "dot localhost": "wss://app.localhost", ".local": "wss://printer.local", ".internal": "wss://db.internal",
            ".lan": "wss://nas.lan", "credentials": "wss://user:pw@community.example", "path": "wss://community.example/nostr",
            "query": "wss://community.example?x=1", "fragment": "wss://community.example#x", "newline": "wss://community.example\n",
            "embedded newline": "wss://community.example\nwss://other.example", "space": "wss://community.example ",
            "port zero": "wss://community.example:0", "port too big": "wss://community.example:99999",
            "empty label": "wss://community..example", "underscore": "wss://comm_unity.example",
            "resolves to loopback": "wss://evil.example", "resolves to link-local": "wss://linklocal.example",
            "resolves to ipv6 loopback": "wss://v6loop.example", "one bad address among good": "wss://mixed.example",
            "does not resolve": "wss://nope.example",
        }
        for label, url in bad.items():
            with self.subTest(label):
                code, out = self.make("rl-bad", url)
                self.assertEqual(code, 400, (url, out))
                self.assertFalse((ah.CFG.state / "rl-bad.json").exists())
                self.assertFalse((ah.CFG.agents / "rl-bad.env").exists())

    def test_relay_is_stored_and_cannot_be_changed(self):
        code, out = self.make("rl-fixed", "wss://community.example")
        pub = out["pubkey"]
        st = json.loads((ah.CFG.state / "rl-fixed.json").read_text())
        self.assertEqual(st["config"]["relay_url"], "wss://community.example")
        code, out = self.api("PUT", f"/agent/{pub}", {"relay_url": "wss://other.example"})
        self.assertEqual(code, 400)
        self.assertIn("unsupported", out["error"])
        code, _ = self.api("PUT", f"/agent/{pub}", {"model": "m2", "description": "edited"})
        self.assertEqual(code, 200)
        self.assertIn("BUZZ_RELAY_URL=wss://community.example\n", self.env_of("rl-fixed"))
        old_default = ah.CFG.relay_url  # changing the config default later does not move an existing agent
        try:
            ah.CFG.relay_url = "wss://other.example"
            self.api("PUT", f"/agent/{pub}", {"model": "m3"})
            self.assertIn("BUZZ_RELAY_URL=wss://community.example\n", self.env_of("rl-fixed"))
        finally:
            ah.CFG.relay_url = old_default

    def test_agent_from_before_relay_url_existed_uses_the_default(self):
        code, out = self.make("rl-old")
        st = json.loads((ah.CFG.state / "rl-old.json").read_text())
        del st["config"]["relay_url"]
        (ah.CFG.state / "rl-old.json").write_text(json.dumps(st))
        self.assertEqual(self.api("PUT", f"/agent/{out['pubkey']}", {"model": "m2"})[0], 200)
        self.assertIn("BUZZ_RELAY_URL=wss://relay.test\n", self.env_of("rl-old"))

    def test_relay_reaches_the_profile_publisher(self):
        pub_script = self.tmp / "fake-publisher.sh"
        pub_script.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$0.args"\n')
        pub_script.chmod(0o755)
        old = ah.CFG.profile_publisher
        ah.CFG.profile_publisher = [str(pub_script)]
        try:
            code, out = self.make("rl-prof", "wss://community.example")
            pub = out["pubkey"]
            self.assertEqual(self.api("POST", "/activate", {"pubkey": pub, "auth": self.auth_for(pub)})[0], 200)
            args = Path(str(pub_script) + ".args").read_text().split("\n")
            self.assertEqual(args[args.index("--relay") + 1], "wss://community.example")
        finally:
            ah.CFG.profile_publisher = old

    def test_deny_list(self):
        ah.CFG.deny_file.write_text("# blocked\nwss://Evil2.example/  # trailing comment\n\nnot a url\nwss://community.example\n")
        self.DNS = {**self.DNS, "evil2.example": ["203.0.113.50"]}
        for url in ("wss://community.example", "wss://evil2.example"):
            code, out = self.make("rl-deny", url)
            self.assertEqual(code, 403, url)
            self.assertIn("blocked", out["error"])
        self.assertEqual(self.make("rl-deny", "wss://other.example")[0], 200)
        # the deny list also applies to the default relay
        ah.CFG.deny_file.write_text("wss://relay.test\n")
        self.assertEqual(self.make("rl-deny2")[0], 403)

    def test_deny_file_location_is_configurable(self):
        self.assertEqual(ah.CFG.deny_file, ah.CFG.base / "relays.deny")
        cfg = ah.Cfg({"base_dir": str(self.tmp / "d2"), "relay_deny_file": str(self.tmp / "elsewhere.txt")})
        self.assertEqual(cfg.deny_file, self.tmp / "elsewhere.txt")

    def test_new_relay_is_audited_once(self):
        before = len(self.audit_events("new_relay"))
        self.make("rl-n1", "wss://community.example")
        self.make("rl-n2", "wss://community.example")
        self.make("rl-n3", "wss://other.example")
        self.make("rl-n4")  # the default is never "new"
        rows = self.audit_events("new_relay")[before:]
        self.assertEqual([r["relay"] for r in rows], ["wss://community.example", "wss://other.example"])

    def test_rejected_relay_is_not_audited_as_new(self):
        before = len(self.audit_events("new_relay"))
        self.make("rl-n5", "wss://evil.example")
        self.assertEqual(len(self.audit_events("new_relay")), before)

    def test_relays_endpoint(self):
        self.assertEqual(self.api("GET", "/relays", token="wrong")[0], 401)
        self.make("rl-v1", "wss://community.example")
        self.make("rl-v2", "wss://other.example")
        ah.CFG.extra_relays = ["wss://extra.example"]
        code, out = self.api("GET", "/relays")
        self.assertEqual(code, 200)
        self.assertTrue(out["allow_any_relay"])
        by_url = {r["url"]: r for r in out["relays"]}
        self.assertEqual(list(by_url), ["wss://relay.test", "wss://community.example", "wss://extra.example", "wss://other.example"])
        self.assertTrue(by_url["wss://relay.test"]["default"])
        self.assertFalse(by_url["wss://other.example"]["default"])
        self.assertEqual(by_url["wss://community.example"]["name"], "Community One")  # from NIP-11
        self.assertIsNone(by_url["wss://other.example"]["name"])

    def test_nip11_names_are_cached_and_failures_do_not_break(self):
        calls = []

        def fetch(url):
            calls.append(url)
            raise OSError("down")
        ah.fetch_nip11_name = fetch
        self.api("GET", "/relays")
        self.api("GET", "/relays")
        self.assertEqual(calls.count("wss://relay.test"), 1)
        self.assertEqual(self.api("GET", "/relays")[0], 200)

    def test_host_name_in_info(self):
        ah.CFG.host_name = "castitat"
        code, out = self.api("GET", "/info")
        self.assertEqual(out["host_name"], "castitat")
        self.assertEqual(ah.Cfg({"host_name": " lab-box "}).host_name, "lab-box")
        self.assertEqual(ah.Cfg({}).host_name, ah.socket.gethostname().split(".")[0])

    def test_info_reports_what_the_host_accepts(self):
        ah.CFG.allow_any_relay, ah.CFG.extra_relays = False, ["wss://extra.example"]
        code, out = self.api("GET", "/info")
        self.assertFalse(out["allow_any_relay"])
        self.assertEqual(out["accepted_relays"], ["wss://relay.test", "wss://extra.example"])
        self.assertEqual(out["relay_url"], "wss://relay.test")

    def test_allow_any_relay_false_accepts_only_config_and_extra(self):
        ah.CFG.allow_any_relay, ah.CFG.extra_relays = False, ["wss://extra.example"]
        self.assertEqual(self.make("rl-a1", "wss://relay.test")[0], 200)
        self.assertEqual(self.make("rl-a2")[0], 200)
        self.assertEqual(self.make("rl-a3", "wss://EXTRA.example/")[0], 200)
        code, out = self.make("rl-a4", "wss://community.example")
        self.assertEqual(code, 403)
        self.assertIn("not accepted", out["error"])
        self.assertIn("wss://relay.test", out["error"])
        self.assertFalse((ah.CFG.state / "rl-a4.json").exists())
        self.assertNotIn("wss://extra.example", [r["relay"] for r in self.audit_events("new_relay")])  # configured, so not "new"
        # even a listed extra relay must still pass the safety checks
        ah.CFG.extra_relays = ["wss://evil.example"]
        self.assertEqual(self.make("rl-a5", "wss://evil.example")[0], 400)

    def test_allow_any_relay_true_accepts_unlisted_public_relays(self):
        ah.CFG.allow_any_relay = True
        self.assertEqual(self.make("rl-t1", "wss://community.example")[0], 200)

    def test_config_validation_of_relays(self):
        for raw in ({"relay_url": "ws://x.example"}, {"relay_url": "wss://x.example/path"}, {"extra_relays": ["http://x"]}):
            with self.assertRaises(SystemExit):
                ah.Cfg(raw)
        c = ah.Cfg({"relay_url": "WSS://Relay.Example/", "extra_relays": ["wss://A.example", "wss://relay.example"]})
        self.assertEqual((c.relay_url, c.extra_relays, c.allow_any_relay), ("wss://relay.example", ["wss://a.example"], False))


@unittest.skipUnless(shutil.which("systemd-run") and os.environ.get("XDG_RUNTIME_DIR"), "needs a systemd user session")
class SystemdQuotingTests(unittest.TestCase):
    def test_env_file_roundtrip_through_real_systemd(self):
        values = {"Q1": 'has "double" quotes', "Q2": "dollar $HOME and ${X}", "Q3": r"back\slash \n literal",
                  "Q4": "single 'quote'", "Q5": "mix \"$\\' end", "Q6": "tab\there", "Q7": "hash # and = sign; semi"}
        with tempfile.NamedTemporaryFile("w", suffix=".env", delete=False) as f:
            f.write("".join(f"{k}={ah.env_quote(v)}\n" for k, v in values.items()))
        try:
            for k, v in values.items():
                r = subprocess.run(["systemd-run", "--user", "--wait", "--pipe", "--quiet", "-p", f"EnvironmentFile={f.name}",
                                    "printenv", k], capture_output=True, text=True)
                self.assertEqual(r.stdout.rstrip("\n"), v, k)
        finally:
            os.unlink(f.name)


if __name__ == "__main__":
    unittest.main()
