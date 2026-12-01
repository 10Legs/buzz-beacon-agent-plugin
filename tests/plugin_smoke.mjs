// Smoke test for the built plugin: drives provision/activate/instructions/remove against a fake host.
// Run: python3 scripts/build_plugin.py --origin https://agents.example.net:8443 && node tests/plugin_smoke.mjs [path/to/plugin.js]
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import path from "node:path";

const store = new Map();
globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) };

const RELAY = "wss://relay.example";
const PK = "a".repeat(64), OWNER = "b".repeat(64);
const agents = {};
const calls = [];
let legacy = false; // simulate an older service without GET /info
function host(req) {
  calls.push(`${req.method} ${req.url}`);
  assert.equal(req.headers.Authorization, "Bearer t0k");
  const u = new URL(req.url), b = req.body ? JSON.parse(req.body) : null;
  const ok = (o, s = 200) => ({ status: s, headers: {}, body: JSON.stringify(o) });
  if (u.pathname === "/info" && legacy) return ok({ error: "not found" }, 404);
  if (u.pathname === "/info") return ok({ name: "buzz-beacon-agent-plugin", version: "0.1.0", relay_url: RELAY + "/", harnesses: ["claude", "codex"], folder_roots: ["/srv/projects"], new_folder_root: "/srv/projects", new_folder_template: "/srv/projects/<name>" });
  if (u.pathname === "/provision") { if (agents[PK]) return ok({ error: "exists" }, 409); agents[PK] = { name: b.name, status: "provisioned", config: b }; return ok({ pubkey: PK }); }
  if (u.pathname === "/activate") { agents[PK].status = "active"; agents[PK].owner = b.auth[1]; return ok({}); }
  const m = u.pathname.match(/^\/agent\/(\w+)$/);
  if (m) {
    const a = agents[m[1]];
    if (!a) return ok({ error: "not found" }, 404);
    if (req.method === "GET") return ok(a);
    if (req.method === "PUT") { Object.assign(a.config, b); return ok({}); }
    if (req.method === "DELETE") { delete agents[m[1]]; return ok({}); }
  }
  return ok({ error: "bad route" }, 400);
}

let type, card;
const mod = await import(pathToFileURL(path.resolve(process.argv[2] || "plugin/dist/agent-host/plugin.js")).href);
mod.apply({
  react: { createElement: () => null, useState: (v) => [v, () => {}], useEffect: () => {} },
  host: { request: async (r) => host(r) },
  agents: { register: (t) => { type = t; } },
  settingsCards: { register: (c) => { card = c; } },
});
assert.equal(type.title, "Self-hosted");
assert.equal(card.title, "Self-hosted agents");

// No token: clear error naming the settings card.
await assert.rejects(type.remote.provision({ name: "Test Bot", community: RELAY, config: {} }), /Settings → Self-hosted agents/);
localStorage.setItem("tenlegs.agent-host/token", "t0k");

// Wrong community refused, using /info relay_url.
await assert.rejects(type.remote.provision({ name: "Test Bot", community: "wss://other.example", config: {} }), /serves wss:\/\/relay.example/);

// Happy path; trailing slash differences ignored.
const r = await type.remote.provision({ name: "Test Bot", community: RELAY, config: { harness: "codex", env_text: "FOO=bar" } });
assert.equal(r.pubkey, PK);
assert.equal(agents[PK].config.name, "test-bot");
assert.deepEqual(agents[PK].config.env_vars, { FOO: "bar" });
assert.deepEqual(agents[PK].config.folder, { mode: "new" });

// Retry after a provision Desktop didn't see: reuses the pending agent.
assert.equal((await type.remote.provision({ name: "Test Bot", community: RELAY, config: {} })).pubkey, PK);

await type.remote.activate({ pubkey: PK, auth: ["auth", OWNER, "sig"] });
assert.equal(agents[PK].status, "active");
assert.equal(JSON.parse(localStorage.getItem("tenlegs.agent-host/pending"))["test-bot"], undefined);

await type.remote.instructions.set({ pubkey: PK, instructions: "be nice" });
assert.equal(await type.remote.instructions.get({ pubkey: PK }), "be nice");
await type.remote.profile({ pubkey: PK, name: "Renamed" });
assert.equal(agents[PK].config.display_name, "Renamed");

// Existing folder needs a path.
delete agents[PK];
await assert.rejects(type.remote.provision({ name: "Other", community: RELAY, config: { folder_mode: "existing" } }), /existing folder/);

await type.remote.remove({ pubkey: PK }); // 404 tolerated
assert.equal(calls.filter((c) => c.endsWith("/info")).length, 1, "/info cached");
// Older service without /info: no community check, provision still works.
legacy = true;
localStorage.setItem("tenlegs.agent-host/token", "t0k"); // same token: force a fresh /info via a new apply
let type2;
mod.apply({
  react: { createElement: () => null, useState: (v) => [v, () => {}], useEffect: () => {} },
  host: { request: async (r) => host(r) },
  agents: { register: (t) => { type2 = t; } },
  settingsCards: { register: () => {} },
});
assert.equal((await type2.remote.provision({ name: "Legacy Bot", community: "wss://anything.example", config: {} })).pubkey, PK);

console.log("plugin smoke: ok");
