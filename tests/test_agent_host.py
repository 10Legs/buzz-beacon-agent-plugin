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
