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
import argparse, json, os, re, sys

ap = argparse.ArgumentParser(description="Build the buzz-beacon-agent-plugin Desktop plugin.")
ap.add_argument("--origin", required=True, help="HTTPS origin of your agent host, e.g. https://agents.example.net:8443")
ap.add_argument("--label", default=None, help='agent type name shown in Desktop (default: from the origin host, else "Self-hosted")')
ap.add_argument("--id", dest="plugin_id", default=None, help="plugin id (default from the manifest template)")
ap.add_argument("--out", default=None, help="output folder (default plugin/dist/agent-host)")
a = ap.parse_args()

if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d{1,5})?", a.origin):
    sys.exit("origin must be https://host[:port] with no path or trailing slash")


def default_label(origin):
    host = origin[len("https://"):].split(":")[0]
    first = host.split(".")[0]
    generic = {"agents", "agent", "agent-host", "api", "buzz", "host", "server", "localhost", "www"}
    if "." not in host or re.fullmatch(r"[0-9.]+", host) or first in generic or not re.fullmatch(r"[a-z][a-z0-9-]{1,38}", first.lower()):
        return "Self-hosted"
    return first[0].upper() + first[1:].lower()


label = (a.label if a.label is not None else default_label(a.origin)).strip()
if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}", label):
    sys.exit("label: 1-40 characters, letters, digits, space, . _ -")

here = os.path.dirname(os.path.abspath(__file__))
src = os.path.join(here, "..", "plugin")
out = a.out or os.path.join(here, "..", "plugin", "dist", "agent-host")
os.makedirs(out, exist_ok=True)

with open(os.path.join(src, "manifest.template.json")) as f:
    manifest = json.load(f)
plugin_id = a.plugin_id or manifest["id"]
if not re.fullmatch(r"[a-z][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)*", plugin_id) or len(plugin_id) > 80:
    sys.exit("id: lowercase letters, digits, '.' and '-', starting with a letter, at most 80 characters")
manifest["id"] = plugin_id
manifest["name"] = f"{label} agents"
manifest["host"]["networkOrigins"] = [a.origin]
with open(os.path.join(out, "manifest.json"), "w") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")

with open(os.path.join(src, "plugin.template.js")) as f:
    js = f.read()
for k, v in (("__SERVER_ORIGIN__", a.origin), ("__LABEL__", label), ("__PLUGIN_ID__", plugin_id)):
    assert k in js, f"{k} missing from plugin.template.js"
    js = js.replace(k, v)
assert not re.search(r"__[A-Z_]+__", js), "unfilled placeholder left in plugin.js"
with open(os.path.join(out, "plugin.js"), "w") as f:
    f.write(js)
print(f"built {os.path.normpath(out)} for {a.origin} (label {label!r}, id {plugin_id})")
