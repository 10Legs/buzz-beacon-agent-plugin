"""Build the Buzz Desktop plugin from the templates in ../plugin. The ONE implementation behind both
scripts/build_plugin.py (writes a folder) and server/agent_host.py (serves it at /plugin/), so the two cannot drift.

Standard library only. Everything returned is bytes, exactly as it is written to disk or sent over HTTP.
"""
import hashlib
import json
import os
import re

ORIGIN_RE = re.compile(r"https://[A-Za-z0-9.-]+(:\d{1,5})?")
LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}")
ID_RE = re.compile(r"[a-z][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)*")
_HERE = os.path.dirname(os.path.abspath(__file__))


def template_dir():
    """The folder holding manifest.template.json and plugin.template.js: ../plugin in a checkout, or ./plugin
    next to this file when the server folder was copied somewhere on its own."""
    for d in (os.path.join(_HERE, "..", "plugin"), os.path.join(_HERE, "plugin")):
        if os.path.exists(os.path.join(d, "plugin.template.js")):
            return os.path.normpath(d)
    raise FileNotFoundError("plugin templates not found next to server/ (expected ../plugin or ./plugin)")


def check_origin(origin):
    if not isinstance(origin, str) or not ORIGIN_RE.fullmatch(origin):
        raise ValueError("origin must be https://host[:port] with no path or trailing slash")
    return origin


def default_label(origin):
    host = origin[len("https://"):].split(":")[0]
    first = host.split(".")[0]
    generic = {"agents", "agent", "agent-host", "api", "buzz", "host", "server", "localhost", "www"}
    if "." not in host or re.fullmatch(r"[0-9.]+", host) or first in generic or not re.fullmatch(r"[a-z][a-z0-9-]{1,38}", first.lower()):
        return "Self-hosted"
    return first[0].upper() + first[1:].lower()


def build(origin, label=None, plugin_id=None, tdir=None):
    """Returns a dict: id, label, origin, manifest (bytes, manifest.json), plugin_js (bytes), artifact (bytes, the single
    file Buzz Desktop installs from a URL: what `buzzodz plugin pack` writes) and sha256 (hex of artifact).
    Raises ValueError on bad input."""
    check_origin(origin)
    label = (label if label is not None else default_label(origin)).strip()
    if not LABEL_RE.fullmatch(label):
        raise ValueError("label: 1-40 characters, letters, digits, space, . _ -")
    tdir = tdir or template_dir()
    with open(os.path.join(tdir, "manifest.template.json")) as f:
        manifest = json.load(f)
    plugin_id = plugin_id or manifest["id"]
    if not ID_RE.fullmatch(plugin_id) or len(plugin_id) > 80:
        raise ValueError("id: lowercase letters, digits, '.' and '-', starting with a letter, at most 80 characters")
    manifest["id"] = plugin_id
    manifest["name"] = f"{label} agents"
    manifest["host"]["networkOrigins"] = [origin]
    manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode()

    with open(os.path.join(tdir, "plugin.template.js")) as f:
        js = f.read()
    for k, v in (("__SERVER_ORIGIN__", origin), ("__LABEL__", label), ("__PLUGIN_ID__", plugin_id)):
        assert k in js, f"{k} missing from plugin.template.js"
        js = js.replace(k, v)
    assert not re.search(r"__[A-Z_]+__", js), "unfilled placeholder left in plugin.js"
    js_bytes = js.encode()

    # Desktop's artifact: compact JSON {manifest, code}; fields in the order its Rust structs write them
    # (crates/plugin-manager: Manifest, HostGrants, Artifact). Desktop only checks the hash of these bytes.
    art_manifest = {k: manifest[k] for k in ("id", "name", "apiVersion", "description") if k in manifest}
    art_manifest["host"] = {"commands": [], "networkOrigins": manifest["host"]["networkOrigins"]}
    artifact = json.dumps({"manifest": art_manifest, "code": js}, separators=(",", ":"), ensure_ascii=False).encode()
    return {"id": plugin_id, "label": label, "origin": origin, "manifest": manifest_bytes, "plugin_js": js_bytes,
            "artifact": artifact, "sha256": hashlib.sha256(artifact).hexdigest()}
