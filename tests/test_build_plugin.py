"""Tests for scripts/build_plugin.py and, when node is installed, a smoke test of the built plugin."""
import json, os, re, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUILD = os.path.join(ROOT, "scripts", "build_plugin.py")
ORIGIN = "https://agents.example.net:8443"


def build(*args):
    return subprocess.run([sys.executable, BUILD, *args], capture_output=True, text=True)


class BuildPluginTest(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.out)

    def test_builds_with_defaults(self):
        r = build("--origin", ORIGIN, "--out", self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.out, "manifest.json")) as f:
            m = json.load(f)
        self.assertEqual(m["host"]["networkOrigins"], [ORIGIN])
        self.assertEqual(m["id"], "tenlegs.agent-host")
        self.assertEqual(m["name"], "Self-hosted agents")
        with open(os.path.join(self.out, "plugin.js")) as f:
            js = f.read()
        self.assertIsNone(re.search(r"__[A-Z_]+__", js))
        self.assertIn(f'const ORIGIN = "{ORIGIN}";', js)
        self.assertIn('const LABEL = "Self-hosted";', js)

    def test_default_label_comes_from_the_origin_host_name(self):
        for origin, want in (("https://castitat.tail234f4a.ts.net:10448", "Castitat"), ("https://Labbox.example.net", "Labbox"),
                             ("https://agents.example.net:8443", "Self-hosted"), ("https://192.0.2.7:8443", "Self-hosted"),
                             ("https://localhost:8443", "Self-hosted")):
            with self.subTest(origin=origin):
                self.assertEqual(build("--origin", origin, "--out", self.out).returncode, 0)
                with open(os.path.join(self.out, "manifest.json")) as f:
                    self.assertEqual(json.load(f)["name"], f"{want} agents")

    def test_label_and_id(self):
        r = build("--origin", ORIGIN, "--label", "Home lab", "--id", "example.home-agents", "--out", self.out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.out, "manifest.json")) as f:
            m = json.load(f)
        self.assertEqual((m["id"], m["name"]), ("example.home-agents", "Home lab agents"))

    def test_rejects_bad_input(self):
        for args in (
            [],
            ["--origin", "http://agents.example.net"],
            ["--origin", ORIGIN + "/"],
            ["--origin", ORIGIN + "/path"],
            ["--origin", ORIGIN, "--label", 'bad"label'],
            ["--origin", ORIGIN, "--id", "Bad_Id"],
        ):
            with self.subTest(args=args):
                self.assertNotEqual(build(*args, "--out", self.out).returncode, 0)

    def test_templates_have_no_host_specifics(self):
        for name in ("plugin.template.js", "manifest.template.json"):
            with open(os.path.join(ROOT, "plugin", name)) as f:
                text = f.read()
            self.assertNotRegex(text, r"/home/|/Users/|\.ts\.net|wss://[a-z]")

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_plugin_smoke(self):
        self.assertEqual(build("--origin", ORIGIN, "--out", self.out).returncode, 0)
        r = subprocess.run(["node", os.path.join(ROOT, "tests", "plugin_smoke.mjs"), os.path.join(self.out, "plugin.js")],
                           capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
