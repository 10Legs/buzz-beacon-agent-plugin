#!/usr/bin/env python3
"""Build the installable plugin folder from the templates.

  python3 scripts/build_plugin.py --origin https://agents.example.net:8443
  python3 scripts/build_plugin.py --origin https://agents.example.net:8443 --label "Home lab"

Writes plugin/dist/agent-host/{manifest.json,plugin.js} (or --out DIR). The origin must be an exact HTTPS origin (scheme, host,
optional port; no path): the address of your agent_host.py server. Buzz Desktop only lets the plugin call
origins listed in its manifest, and asks the owner to approve that origin at install time.

--label names the agent type in Desktop ("New agent -> Harness -> <label>") and the Settings card
("<label> agents"). Default: the first part of the origin's host name, capitalised, when that looks like a
machine name (https://castitat.example.ts.net -> "Castitat"); otherwise "Self-hosted". Where the agents
actually run is whatever the service reports as host_name in /info; the Settings card shows it.

--id overrides the plugin id (default tenlegs.agent-host). Only needed to install two builds side by side,
for example for two different agent hosts. Changing the id later is a fresh install: paste the token again.
"""
import argparse, os, sys

ap = argparse.ArgumentParser(description="Build the buzz-beacon-agent-plugin Desktop plugin.")
ap.add_argument("--origin", required=True, help="HTTPS origin of your agent host, e.g. https://agents.example.net:8443")
ap.add_argument("--label", default=None, help='agent type name shown in Desktop (default: from the origin host, else "Self-hosted")')
ap.add_argument("--id", dest="plugin_id", default=None, help="plugin id (default from the manifest template)")
ap.add_argument("--out", default=None, help="output folder (default plugin/dist/agent-host)")
a = ap.parse_args()

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(here, "..", "server"))
import plugin_build  # noqa: E402  (the same code agent_host.py serves from)

try:
    built = plugin_build.build(a.origin, a.label, a.plugin_id, tdir=os.path.join(here, "..", "plugin"))
except ValueError as e:
    sys.exit(str(e))
out = a.out or os.path.join(here, "..", "plugin", "dist", "agent-host")
os.makedirs(out, exist_ok=True)
for name, key in (("manifest.json", "manifest"), ("plugin.js", "plugin_js")):
    with open(os.path.join(out, name), "wb") as f:
        f.write(built[key])
print(f"built {os.path.normpath(out)} for {a.origin} (label {built['label']!r}, id {built['id']})")
