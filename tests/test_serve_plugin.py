"""The service serves its own Desktop plugin at /plugin/ (public_origin), built by the same code as scripts/build_plugin.py."""
import hashlib
import json
import os
import re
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

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
import agent_host as ah  # noqa: E402
import plugin_build  # noqa: E402

ORIGIN = "https://agents.example.ts.net:8443"
TOKEN = "serve-plugin-test-token"


def get(port, path, token=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, r.read(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read(), e.headers


class Serving(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = ah.CFG
        cls.tmp = Path(tempfile.mkdtemp(prefix="serve-plugin-test-")).resolve()
        cls.start({"public_origin": ORIGIN, "plugin_label": "Lab box"})

    @classmethod
    def start(cls, extra):
        ah.CFG = ah.Cfg({"base_dir": str(cls.tmp / "data"), "relay_url": "wss://relay.test", "owners": ["a" * 64],
                         "use_systemd": False, **extra})
        ah.init_dirs()
        ah.CFG.token_file.write_text(TOKEN + "\n")
        ah.PLUGIN_LIMIT.hits.clear()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), ah.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        if getattr(cls, "srv", None):
            cls.srv.shutdown()
        cls.srv, cls.port = srv, srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        ah.CFG = cls.saved
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_matches_build_plugin_byte_for_byte(self):
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out)
        r = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_plugin.py"), "--origin", ORIGIN,
                            "--label", "Lab box", "--out", out], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        for route, name in (("/plugin/manifest.json", "manifest.json"), ("/plugin/plugin.js", "plugin.js")):
            code, body, _ = get(self.port, route)
            self.assertEqual(code, 200)
            self.assertEqual(body, (Path(out) / name).read_bytes(), name)

    def test_artifact_is_the_single_file_desktop_installs(self):
        code, body, h = get(self.port, "/plugin/agent-host.json")
        self.assertEqual(code, 200)
        self.assertIn("application/json", h["Content-Type"])
        a = json.loads(body)
        self.assertEqual(set(a), {"manifest", "code"})
        self.assertEqual(a["code"], get(self.port, "/plugin/plugin.js")[1].decode())
        m = a["manifest"]
        self.assertEqual((m["id"], m["name"], m["apiVersion"]), ("tenlegs.agent-host", "Lab box agents", 1))
        self.assertEqual(m["host"]["networkOrigins"], [ORIGIN])
        self.assertEqual(list(m), ["id", "name", "apiVersion", "description", "host"])
        self.assertTrue(body.startswith(b'{"manifest":{"id":'))  # compact, as `buzzodz plugin pack` writes it
        self.assertLess(len(body), 8 * 1024 * 1024)

    def test_page_shows_the_hash_of_the_artifact(self):
        _, art, _ = get(self.port, "/plugin/agent-host.json")
        sha = hashlib.sha256(art).hexdigest()
        for path in ("/plugin/", "/plugin"):
            code, page, h = get(self.port, path)
            self.assertEqual(code, 200)
            self.assertIn("text/html", h["Content-Type"])
            text = page.decode()
            self.assertIn(sha, text)
            self.assertIn(ORIGIN + "/plugin/agent-host.json", text)
            self.assertIn("tenlegs.agent-host", text)
            self.assertIn("buzz://plugin-install/?url=", text)
            self.assertNotIn(TOKEN, text)

    def test_no_secrets_anywhere(self):
        for path in ("/plugin/", "/plugin/manifest.json", "/plugin/plugin.js", "/plugin/agent-host.json"):
            body = get(self.port, path)[1].decode()
            self.assertNotIn(TOKEN, body)
            self.assertNotIn("a" * 64, body)
            self.assertNotIn(str(self.tmp), body)

    def test_no_token_needed_and_api_still_protected(self):
        self.assertEqual(get(self.port, "/plugin/")[0], 200)
        self.assertEqual(get(self.port, "/info")[0], 401)
        self.assertEqual(get(self.port, "/info", TOKEN)[0], 200)
        self.assertEqual(get(self.port, "/health")[0], 200)
        self.assertEqual(get(self.port, "/plugin/nope")[0], 404)
        # write methods never reach the public routes
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/plugin/", method="POST", data=b"{}")
        with self.assertRaises(urllib.error.HTTPError) as c:
            urllib.request.urlopen(req)
        self.assertEqual(c.exception.code, 401)

    def test_rate_limited(self):
        ah.PLUGIN_LIMIT.hits.clear()
        codes = [get(self.port, "/plugin/manifest.json")[0] for _ in range(ah.PLUGIN_LIMIT.n + 5)]
        self.assertEqual(codes[:ah.PLUGIN_LIMIT.n], [200] * ah.PLUGIN_LIMIT.n)
        self.assertEqual(set(codes[ah.PLUGIN_LIMIT.n:]), {429})
        ah.PLUGIN_LIMIT.hits.clear()

    def test_label_defaults_to_host_name(self):
        type(self).start({"public_origin": ORIGIN, "host_name": "labbox"})
        try:
            self.assertEqual(json.loads(get(self.port, "/plugin/manifest.json")[1])["name"], "labbox agents")
        finally:
            type(self).start({"public_origin": ORIGIN, "plugin_label": "Lab box"})

    def test_page_escapes_values(self):
        b = plugin_build.build(ORIGIN, "Lab box")
        b["label"] = "<script>x</script>"
        self.assertNotIn("<script>x", ah.plugin_page(b))

    def test_served_js_is_valid_and_has_no_placeholders(self):
        js = get(self.port, "/plugin/plugin.js")[1].decode()
        self.assertIsNone(re.search(r"__[A-Z_]+__", js))
        self.assertIn(f'const ORIGIN = "{ORIGIN}";', js)


class Unset(unittest.TestCase):
    def test_404_with_hint_when_public_origin_unset(self):
        saved = ah.CFG
        tmp = Path(tempfile.mkdtemp()).resolve()
        try:
            ah.CFG = ah.Cfg({"base_dir": str(tmp), "relay_url": "wss://relay.test", "owners": ["a" * 64], "use_systemd": False})
            srv = ThreadingHTTPServer(("127.0.0.1", 0), ah.Handler)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            for path in ("/plugin/", "/plugin/manifest.json", "/plugin/plugin.js", "/plugin/agent-host.json"):
                code, body, _ = get(srv.server_address[1], path)
                self.assertEqual(code, 404)
                self.assertIn("public_origin", body.decode())
            srv.shutdown()
        finally:
            ah.CFG = saved
            shutil.rmtree(tmp, ignore_errors=True)


class ConfigValidation(unittest.TestCase):
    def test_public_origin_validated_like_build_plugin(self):
        for bad in ("http://agents.example.net", "https://agents.example.net/", "https://agents.example.net/x",
                    "agents.example.net", "https://", "https://a b.example.net"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                ah.Cfg({"public_origin": bad, "relay_url": "wss://relay.test", "owners": ["a" * 64]})
        c = ah.Cfg({"public_origin": ORIGIN, "relay_url": "wss://relay.test", "owners": ["a" * 64]})
        self.assertEqual(c.public_origin, ORIGIN)

    def test_plugin_label_validated(self):
        with self.assertRaises(SystemExit):
            ah.Cfg({"plugin_label": "bad/label", "relay_url": "wss://relay.test", "owners": ["a" * 64]})


class SharedBuild(unittest.TestCase):
    def test_rejects_bad_input(self):
        for args in (("http://x.example",), (ORIGIN, "bad/label"), (ORIGIN, None, "Bad Id")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                plugin_build.build(*args)

    def test_artifact_hash_is_of_artifact_bytes(self):
        b = plugin_build.build(ORIGIN)
        self.assertEqual(b["sha256"], hashlib.sha256(b["artifact"]).hexdigest())


if __name__ == "__main__":
    unittest.main()
