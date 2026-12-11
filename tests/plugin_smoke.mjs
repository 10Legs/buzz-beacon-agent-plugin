// Smoke test for the built plugin: drives provision/activate/instructions/remove against a fake host.
// Run: python3 scripts/build_plugin.py --origin https://agents.example.net:8443 && node tests/plugin_smoke.mjs [path/to/plugin.js]
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import path from "node:path";
import fs from "node:fs";

const store = new Map();
globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) };

const RELAY = "wss://relay.example";
const PK = "a".repeat(64), OWNER = "b".repeat(64);
const agents = {};
const calls = [];
let legacy = false; // simulate an older service without GET /info
let infoOverride = {}; // fields of GET /info a test replaces
const INFO = { name: "buzz-beacon-agent-plugin", version: "0.2.0", host_name: "labbox", relay_url: RELAY + "/", allow_any_relay: true, accepted_relays: [RELAY], harnesses: ["claude", "codex"], folder_roots: ["/srv/projects"], new_folder_root: "/srv/projects", new_folder_template: "/srv/projects/<name>" };
function host(req) {
  calls.push(`${req.method} ${req.url}`);
  assert.equal(req.headers.Authorization, "Bearer t0k");
  const u = new URL(req.url), b = req.body ? JSON.parse(req.body) : null;
  const ok = (o, s = 200) => ({ status: s, headers: {}, body: JSON.stringify(o) });
  if (u.pathname === "/info" && legacy) return ok({ error: "not found" }, 404);
  if (u.pathname === "/info") return ok({ ...INFO, ...infoOverride });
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

let type, card, cardComponent;
// provisioning goes through a fresh apply() so a changed /info is picked up (the plugin caches it per session)
async function provisionFresh(args) {
  let t;
  mod.apply({ ...stubCtx, agents: { register: (x) => { t = x; } }, settingsCards: { register: () => {} } });
  return t.remote.provision(args);
}
const mod = await import(pathToFileURL(path.resolve(process.argv[2] || "plugin/dist/agent-host/plugin.js")).href);
const stubCtx = {
  react: { createElement: () => null, useState: (v) => [v, () => {}], useEffect: () => {} },
  host: { ctx: true, async request(r) { if (!this || !this.ctx) throw new TypeError("undefined is not an object (evaluating 'this.ctx')"); return host(r); } },
};
mod.apply({ ...stubCtx, agents: { register: (t) => { type = t; } }, settingsCards: { register: (c) => { card = c; } } });
assert.equal(type.title, "Self-hosted");
assert.equal(card.title, "Self-hosted agents");

// No token: clear error naming the settings card.
await assert.rejects(type.remote.provision({ name: "Test Bot", community: RELAY, config: {} }), /Settings → Self-hosted agents/);
localStorage.setItem("tenlegs.agent-host/token", "t0k");

// Not a wss:// community address.
await assert.rejects(type.remote.provision({ name: "Test Bot", community: "https://relay.example", config: {} }), /isn't a wss:\/\/ relay/);

// A host that is not allow_any_relay refuses a community it does not accept, with a clear message and no request.
infoOverride = { allow_any_relay: false, accepted_relays: [RELAY, "wss://second.example"] };
let nProvision = calls.filter((c) => c.includes("/provision")).length;
await assert.rejects(provisionFresh({ name: "Test Bot", community: "wss://other.example", config: {} }), /labbox is not set up for wss:\/\/other.example\. It accepts: wss:\/\/relay.example, wss:\/\/second.example/);
assert.equal(calls.filter((c) => c.includes("/provision")).length, nProvision);
// ... but an accepted one goes through, normalised (case, trailing slash).
assert.equal((await provisionFresh({ name: "Second Bot", community: "WSS://Second.example/", config: {} })).pubkey, PK);
assert.equal(agents[PK].config.relay_url, "wss://second.example");
delete agents[PK];
infoOverride = {};

const infoCalls = () => calls.filter((c) => c.endsWith("/info")).length;
const infoBefore = infoCalls();
// Happy path: the community Desktop passes is sent as relay_url, normalised.
const r = await type.remote.provision({ name: "Test Bot", community: RELAY + "/", config: { harness: "codex", env_text: "FOO=bar" } });
assert.equal(r.pubkey, PK);
assert.equal(agents[PK].config.relay_url, RELAY);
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
assert.equal(infoCalls() - infoBefore, 0, "/info cached across calls in one session");
// A 0.1 host (has /info, no allow_any_relay): it cannot take relay_url, so another community gets a clear message.
infoOverride = { version: "0.1.0", allow_any_relay: undefined, accepted_relays: undefined, host_name: undefined };
await assert.rejects(provisionFresh({ name: "Old Bot", community: "wss://other.example", config: {} }), /older version that only serves wss:\/\/relay.example\/\. Upgrade/);
assert.equal((await provisionFresh({ name: "Old Bot", community: RELAY, config: {} })).pubkey, PK);
assert.equal(agents[PK].config.relay_url, undefined);
delete agents[PK];
infoOverride = {};
// Older service without /info (castitat-agentd): relay_url is still sent; the host decides.
legacy = true;
localStorage.setItem("tenlegs.agent-host/token", "t0k"); // same token: force a fresh /info via a new apply
let type2;
mod.apply({
  react: { createElement: () => null, useState: (v) => [v, () => {}], useEffect: () => {} },
  host: { ctx: true, async request(r) { if (!this || !this.ctx) throw new TypeError("undefined is not an object (evaluating 'this.ctx')"); return host(r); } },
  agents: { register: (t) => { type2 = t; } },
  settingsCards: { register: () => {} },
});
assert.equal((await type2.remote.provision({ name: "Legacy Bot", community: "wss://anything.example", config: {} })).pubkey, PK);
assert.equal(agents[PK].config.relay_url, "wss://anything.example");

// Connect: start, then poll until the token arrives. No bearer token is sent (the person has none yet).
{
  const seen = [];
  const answers = [{ status: 200, body: JSON.stringify({ id: "i".repeat(22), code: "ABC-234", word: "maple", expires_in: 600, bot: { name: "Enroller", npub: "npub1x" } }) },
    { status: 200, body: JSON.stringify({ status: "waiting", expires_in: 590 }) },
    { status: 200, body: JSON.stringify({ status: "connected", word: "maple", token: "bu1_abc" }) },
    { status: 404, body: JSON.stringify({ error: "unknown or forgotten code: press Connect again" }) }];
  const flow = mod.connectFlow(async (r) => { seen.push(r); return answers.shift(); }, "https://agents.example.net:8443");
  const st = await flow.start();
  assert.equal(st.code, "ABC-234");
  assert.equal((await flow.poll(st.id)).status, "waiting");
  assert.equal((await flow.poll(st.id)).token, "bu1_abc");
  await assert.rejects(flow.poll(st.id), (e) => e.status === 404 && /press Connect again/.test(e.message));
  assert.equal(seen[0].url, "https://agents.example.net:8443/enroll/start");
  assert.equal(seen[0].method, "POST");
  assert.equal(seen[1].url, `https://agents.example.net:8443/enroll/${"i".repeat(22)}`);
  assert.ok(seen.every((r) => !("Authorization" in r.headers)), "Connect sends no token");
  await assert.rejects(mod.connectFlow(async () => { throw new Error("offline"); }, "https://h.example").start(), /Can't reach the agent host at https:\/\/h.example \(offline\)/);
}
// Connect survives closing Settings: the open request is kept (without any token) and picked up again until it expires.
{
  const mem = new Map();
  const storage = { getItem: (k) => (mem.has(k) ? mem.get(k) : null), setItem: (k, v) => mem.set(k, String(v)), removeItem: (k) => mem.delete(k) };
  const st = { id: "i".repeat(22), code: "ABC-234", word: "maple", expires_in: 600, bot: { name: "Enroller" } };
  assert.equal(mod.loadPendingConnect(storage, 1000), null, "nothing saved yet");
  mod.savePendingConnect(storage, st, 5000);
  assert.ok(![...mem.values()].some((v) => /token/i.test(v)), "no token is stored");
  const back = mod.loadPendingConnect(storage, 1000);
  assert.equal(back.st.code, "ABC-234");
  assert.equal(back.deadline, 5000);
  assert.equal(mod.loadPendingConnect(storage, 5000), null, "expired request is dropped");
  assert.equal(mem.size, 0, "expired request is cleared from storage");
  mod.savePendingConnect(storage, st, 5000);
  mod.clearPendingConnect(storage);
  assert.equal(mod.loadPendingConnect(storage, 1000), null);
  mod.savePendingConnect(storage, st, 5000);
  const key = [...mem.keys()][0];
  for (const bad of ["not json", "{}", JSON.stringify({ st: { id: 3 }, deadline: 9e12 }), JSON.stringify({ st, deadline: "soon" })]) {
    mem.set(key, bad);
    assert.equal(mod.loadPendingConnect(storage, 1000), null, `rejects ${bad}`);
    assert.equal(mem.size, 0, "bad record is cleared");
  }
  // A storage that throws must not break Connect.
  const broken = { getItem() { throw new Error("blocked"); }, setItem() { throw new Error("blocked"); }, removeItem() { throw new Error("blocked"); } };
  mod.savePendingConnect(broken, st, 5000);
  assert.equal(mod.loadPendingConnect(broken, 1000), null);
}
console.log("plugin smoke: ok");

// The real host.request needs `this`: handing it over unbound (connectFlow(ctx.host.request, ...)) breaks Connect.
{
  const src = fs.readFileSync(path.resolve(process.argv[2] || "plugin/dist/agent-host/plugin.js"), "utf8");
  assert.ok(!/connectFlow\(ctx\.host\.request[,)]/.test(src), "host.request must not be passed unbound");
}
