// buzz-beacon-agent-plugin plugin: a hosted agent type whose agents run on a machine you control, through agent_host.py.
// Desktop calls remote.provision then remote.activate; both go to the agent host over HTTPS.
// __SERVER_ORIGIN__ and __LABEL__ are filled in by scripts/build_plugin.py.
// The bearer token lives in this device's localStorage (Settings -> <label> agents), never in code or config.
export const inject = ["react", "agents", "host", "settingsCards"];

const ORIGIN = "__SERVER_ORIGIN__";
const LABEL = "__LABEL__";
const PLUGIN_ID = "__PLUGIN_ID__";
const TOKEN_KEY = PLUGIN_ID + "/token";
const PENDING_KEY = PLUGIN_ID + "/pending"; // slug -> pubkey, so a retried provision reuses the agent
const CONNECT_KEY = PLUGIN_ID + "/connect"; // the open Connect request, so closing Settings to send the DM does not lose it
const SETTINGS_PATH = `Settings → ${LABEL} agents`;
const HARNESS_NAMES = { claude: "Claude Code", codex: "Codex", opencode: "OpenCode" };
const EFFORTS = ["", "low", "medium", "high", "xhigh", "max"];

const DEFAULTS = {
  harness: "claude",
  model: "",
  effort_level: "",
  description: "",
  system_prompt: "",
  respond_to: "owner-only",
  respond_to_allowlist: "",
  session_policy: "thread",
  parallelism: 1,
  folder_mode: "new",
  folder_path: "",
  env_text: "",
};

const token = () => localStorage.getItem(TOKEN_KEY) || "";
const pending = () => {
  try { return JSON.parse(localStorage.getItem(PENDING_KEY) || "{}"); } catch { return {}; }
};
const setPending = (slug, pubkey) => {
  const p = pending();
  if (pubkey) p[slug] = pubkey; else delete p[slug];
  localStorage.setItem(PENDING_KEY, JSON.stringify(p));
};

// "My Test Bot" -> "my-test-bot"; the service needs [a-z][a-z0-9-]{1,30}.
function slugOf(name) {
  const s = String(name || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^[^a-z]+/, "").replace(/-+$/, "").slice(0, 31).replace(/-+$/, "");
  if (!/^[a-z][a-z0-9-]{1,30}$/.test(s)) throw new Error(`"${name}" can't be turned into an agent name on the host. Use at least two letters or digits, starting with a letter.`);
  return s;
}

const normRelay = (u) => String(u || "").trim().replace(/\/+$/, "").toLowerCase();
const RELAY_OK = /^wss:\/\/[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:\d{1,5})?$/;

// Connect: get a personal token without anyone copying a secret. The host gives a one-time code, the person sends it in a
// direct message to the host's bot inside Buzz (Buzz signs that message, which proves who they are), and polling
// receives the token once. No token is needed for these two calls. Exported on its own so tests can drive it.
// Connect has to survive closing the Settings window: the person must leave it to send the code in a DM.
// Only the request (id, code, word, bot) and its deadline are kept; the token is never stored until accepted.
export function savePendingConnect(storage, st, deadline) {
  try { storage.setItem(CONNECT_KEY, JSON.stringify({ st, deadline })); } catch { /* storage full or blocked: Connect still works while the window stays open */ }
}
export function clearPendingConnect(storage) {
  try { storage.removeItem(CONNECT_KEY); } catch { /* nothing to clear */ }
}
export function loadPendingConnect(storage, now = Date.now()) {
  let p = null;
  try { p = JSON.parse(storage.getItem(CONNECT_KEY) || "null"); } catch { p = null; }
  if (!p || !p.st || typeof p.st.id !== "string" || typeof p.deadline !== "number" || p.deadline <= now) { clearPendingConnect(storage); return null; }
  return p;
}

export function connectFlow(request, origin) {
  async function go(method, path) {
    let res;
    try {
      res = await request({ url: origin + path, method, headers: { "Content-Type": "application/json" }, ...(method === "POST" ? { body: "{}" } : {}), timeoutMs: 20000 });
    } catch (e) {
      throw new Error(`Can't reach the agent host at ${origin} (${e?.message || e}).`);
    }
    let data = {};
    try { data = res.body ? JSON.parse(res.body) : {}; } catch { /* non-JSON */ }
    if (res.status < 200 || res.status >= 300) {
      const err = new Error(data.error || `The agent host answered HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return data;
  }
  return { start: () => go("POST", "/enroll/start"), poll: (id) => go("GET", `/enroll/${encodeURIComponent(id)}`) };
}

export function apply(ctx) {
  const React = ctx.react;
  const h = React.createElement;
  const ui = ctx.reflect?.get?.("ui");

  async function call(method, path, body, timeoutMs = 60000) {
    const t = token();
    if (!t) throw new Error(`The ${LABEL} agent host isn't set up on this device. Paste its token in ${SETTINGS_PATH}.`);
    let res;
    try {
      res = await ctx.host.request({
        url: ORIGIN + path,
        method,
        headers: { Authorization: `Bearer ${t}`, ...(body ? { "Content-Type": "application/json" } : {}) },
        ...(body ? { body: JSON.stringify(body) } : {}),
        timeoutMs,
      });
    } catch (e) {
      throw new Error(`Can't reach the agent host at ${ORIGIN} (${e?.message || e}).`);
    }
    let data = {};
    try { data = res.body ? JSON.parse(res.body) : {}; } catch { /* non-JSON */ }
    if (res.status < 200 || res.status >= 300) {
      const err = new Error(data.error || `The agent host answered HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  // GET /info: {version, host_name, relay_url, allow_any_relay, accepted_relays, harnesses, folder_roots,
  // new_folder_root, new_folder_template}. host_name is where the agents run; the community (relay) an agent
  // registers on is the one Desktop is creating it in, sent as relay_url.
  // An older service without /info answers 404; then info() resolves to { legacy: true } and the plugin
  // falls back to generic folder text, all harnesses, and no community check.
  // Cached per token for the session; cleared when the token changes.
  let infoCache = null; // { token, promise }
  function info(force = false) {
    const t = token();
    if (force || !infoCache || infoCache.token !== t) {
      const promise = call("GET", "/info", undefined, 15000)
        .catch((e) => { if (e.status === 404) return { legacy: true }; throw e; });
      infoCache = { token: t, promise };
      promise.catch(() => { if (infoCache?.promise === promise) infoCache = null; });
    }
    return infoCache.promise;
  }
  function useInfo() {
    const [state, setState] = React.useState({ info: null, error: null });
    React.useEffect(() => {
      let live = true;
      if (!token()) return undefined;
      info().then((i) => live && setState({ info: i, error: null }), (e) => live && setState({ info: null, error: e.message }));
      return () => { live = false; };
    }, []);
    return state;
  }

  function parseEnv(text) {
    const out = {};
    for (const [i, raw] of String(text || "").split("\n").entries()) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) continue;
      const eq = line.indexOf("=");
      if (eq < 1) throw new Error(`Environment line ${i + 1} needs NAME=value`);
      out[line.slice(0, eq).trim()] = line.slice(eq + 1);
    }
    return out;
  }

  function serviceConfig(slug, displayName, picture, cfg) {
    const c = { ...DEFAULTS, ...(cfg || {}) };
    const body = { name: slug, display_name: displayName, harness: c.harness, respond_to: c.respond_to, session_policy: c.session_policy };
    if (c.model.trim()) body.model = c.model.trim();
    if (c.effort_level) body.effort_level = c.effort_level;
    if (c.description.trim()) body.description = c.description.trim();
    if (c.system_prompt.trim()) body.system_prompt = c.system_prompt;
    if (picture) body.avatar_url = picture;
    const p = Number(c.parallelism);
    if (p && p !== 1) body.parallelism = p;
    if (c.respond_to === "allowlist")
      body.respond_to_allowlist = c.respond_to_allowlist.split(/[\s,]+/).filter(Boolean);
    const env = parseEnv(c.env_text);
    if (Object.keys(env).length) body.env_vars = env;
    if (c.folder_mode === "existing") {
      if (!c.folder_path.trim()) throw new Error("Enter the existing folder's absolute path on the host.");
      body.folder = { mode: "existing", path: c.folder_path.trim() };
    } else body.folder = { mode: "new" };
    return body;
  }

  async function view(pubkey) {
    try { return await call("GET", `/agent/${pubkey}`); }
    catch (e) { if (e.status === 404) return null; throw e; }
  }

  // ---------- form ----------
  const label = (text, child, hint) =>
    h("label", { style: { display: "grid", gap: "var(--space-1, 4px)" } },
      h("span", { style: { fontWeight: 600 } }, text), child,
      hint ? h("span", { style: { opacity: 0.7, fontSize: "0.85em" } }, hint) : null);
  const boxStyle = { width: "100%", boxSizing: "border-box", font: "inherit", padding: "6px 8px", borderRadius: 6, border: "1px solid var(--color-border, #8884)", background: "transparent", color: "inherit" };
  const text = (value, onChange, opts = {}) =>
    ui?.Input
      ? h(ui.Input, { value, onValueChange: onChange, placeholder: opts.placeholder, disabled: opts.disabled, type: opts.type || "text", "aria-label": opts.aria })
      : h("input", { value, onChange: (e) => onChange(e.target.value), placeholder: opts.placeholder, disabled: opts.disabled, type: opts.type || "text", style: boxStyle });
  const area = (value, onChange, opts = {}) =>
    h("textarea", { value, onChange: (e) => onChange(e.target.value), rows: opts.rows || 4, placeholder: opts.placeholder, disabled: opts.disabled, spellCheck: false, style: { ...boxStyle, resize: "vertical", fontFamily: opts.mono ? "var(--font-mono, monospace)" : "inherit" } });
  const select = (value, onChange, options, disabled) =>
    h("select", { value, onChange: (e) => onChange(e.target.value), disabled, style: boxStyle },
      options.map(([v, l]) => h("option", { key: v, value: v }, l)));
  const muted = (t) => h("p", { style: { opacity: 0.7, fontSize: "0.85em" } }, t);
  const danger = (t) => h("p", { style: { color: "var(--color-text-danger, #c33)" } }, t);

  function Create({ config, onChange, disabled }) {
    const c = { ...DEFAULTS, ...(config || {}) };
    const set = (k) => (v) => onChange({ ...c, [k]: v });
    const { info: i, error } = useInfo();
    const harnesses = (i?.harnesses?.length ? i.harnesses : Object.keys(HARNESS_NAMES)).map((k) => [k, HARNESS_NAMES[k] || k]);
    const roots = i?.folder_roots || [];
    const newHint = i?.new_folder_template ? `Create new (${i.new_folder_template})` : "Create new";
    const rootsText = roots.length ? roots.join(", ") : "an allowed folder root";
    return h("div", { style: { display: "grid", gap: "var(--space-3, 12px)" } },
      i?.host_name ? muted(`Runs on ${i.host_name}. The agent registers in the community you are creating it in.`) : null,
      !token() ? danger(`Paste the agent host token in ${SETTINGS_PATH} first.`) : null,
      error ? danger(`Can't load the host's settings: ${error}`) : null,
      label("Harness", select(c.harness, set("harness"), harnesses, disabled)),
      label("Model", text(c.model, set("model"), { placeholder: "Harness default", disabled }), "Model id as the harness names it. Empty uses the harness default."),
      label("Thinking", select(c.effort_level, set("effort_level"), EFFORTS.map((e) => [e, e || "Default"]), disabled)),
      label("Description", text(c.description, set("description"), { placeholder: "Shown on its profile (max 280)", disabled })),
      label("Instructions", area(c.system_prompt, set("system_prompt"), { rows: 5, placeholder: "System prompt", disabled })),
      label("Folder", select(c.folder_mode, set("folder_mode"), [["new", newHint], ["existing", `Pick existing under ${rootsText}`]], disabled)),
      c.folder_mode === "existing"
        ? label("Existing folder on the host", text(c.folder_path, set("folder_path"), { placeholder: roots[0] ? roots[0].replace(/\/+$/, "") + "/my-repo" : "/absolute/path", disabled }), `Absolute path under ${rootsText}. Not another agent's folder.`)
        : null,
      label("Responds to", select(c.respond_to, set("respond_to"), [["owner-only", "Only me"], ["anyone", "Anyone"], ["allowlist", "Allowlist"]], disabled)),
      c.respond_to === "allowlist"
        ? label("Allowlist", area(c.respond_to_allowlist, set("respond_to_allowlist"), { rows: 2, placeholder: "hex pubkeys, one per line", mono: true, disabled }))
        : null,
      label("Sessions", select(c.session_policy, set("session_policy"), [["thread", "One per thread"], ["channel", "One per channel"]], disabled)),
      label("Parallel turns", text(String(c.parallelism), (v) => set("parallelism")(v.replace(/[^0-9]/g, "")), { disabled }), "1 to 32."),
      label("Environment", area(c.env_text, set("env_text"), { rows: 3, placeholder: "OPENAI_API_KEY=sk-...", mono: true, disabled }),
        "NAME=value per line. Sent only to the agent host. BUZZ_*, PATH, HOME, LD_* and similar are refused."),
      muted("Not offered by the agent host: name pool, provider, custom command/args."),
    );
  }

  // ---------- settings card ----------
  function Settings() {
    const [value, setValue] = React.useState("");
    const [state, setState] = React.useState(token() ? "A token is saved on this device." : "No token saved.");
    const [busy, setBusy] = React.useState(false);
    const hostName = useInfo().info?.host_name || "";
    const test = async () => {
      setBusy(true);
      try {
        const i = await info(true);
        if (i.legacy) {
          // Older service: no /info. A 404 for an agent that can't exist proves the token was accepted.
          try { await call("GET", "/agent/" + "0".repeat(64), undefined, 15000); setState("Connected (unexpected: zero agent exists)."); }
          catch (e) { if (e.status !== 404) throw e; setState("Connected: token accepted (older agent host without /info)."); }
        } else setState(`Connected: token accepted. Runs on ${i.host_name || "this host"} (${i.name || "agent host"} ${i.version || ""}). Default community ${i.relay_url || "?"}${i.allow_any_relay ? ", any other community allowed" : ""}.`);
      } catch (e) {
        setState(`Failed: ${e.message}`);
      } finally { setBusy(false); }
    };
    const save = () => {
      const t = value.trim();
      if (!t) return;
      localStorage.setItem(TOKEN_KEY, t);
      infoCache = null;
      setValue("");
      setState("Token saved on this device. Use Test connection to check it.");
    };
    const clear = () => { localStorage.removeItem(TOKEN_KEY); infoCache = null; setState("Token removed."); };
    const btn = (labelText, onClick, variant) =>
      ui?.Button ? h(ui.Button, { onClick, disabled: busy, variant, size: "sm" }, labelText) : h("button", { onClick, disabled: busy }, labelText);

    // ---- Connect ----
    const flow = connectFlow((opts) => ctx.host.request(opts), ORIGIN);
    const [cn, setCn] = React.useState(null); // null | {phase: waiting|confirm|failed|done, ...}
    const timer = React.useRef(null);
    React.useEffect(() => () => clearTimeout(timer.current), []);
    const fail = (text) => { clearTimeout(timer.current); clearPendingConnect(localStorage); setCn({ phase: "failed", text }); };
    const stop = () => { clearTimeout(timer.current); clearPendingConnect(localStorage); setCn(null); };
    const watch = (st, deadline) => {
      setCn({ phase: "waiting", st, status: "waiting" });
      const tick = async () => {
        if (Date.now() > deadline) return fail("That code expired. Press Connect to get a new one.");
        try {
          const p = await flow.poll(st.id);
          if (p.status === "connected" && p.token) { clearPendingConnect(localStorage); return setCn({ phase: "confirm", st, token: p.token }); }
          if (p.status === "connected") return fail("That code was already used. Press Connect to start again.");
          if (p.status === "denied") return fail("The admin of this host did not allow it. Ask them if that is a mistake.");
          if (p.status === "expired") return fail("That code expired. Press Connect to get a new one.");
          setCn({ phase: "waiting", st, status: p.status, left: p.expires_in });
        } catch (e) {
          if (e.status === 404) return fail("The host forgot that code (it may have restarted). Press Connect to start again.");
          // a hiccup (network, relay): keep trying until the code expires
        }
        timer.current = setTimeout(tick, 3000);
      };
      timer.current = setTimeout(tick, 500);
    };
    // Reopening Settings picks the open request back up (the person had to leave to send the DM).
    React.useEffect(() => {
      const p = loadPendingConnect(localStorage);
      if (p) watch(p.st, p.deadline);
    }, []);
    const begin = async () => {
      clearTimeout(timer.current);
      try {
        const st = await flow.start();
        const deadline = Date.now() + (st.expires_in + 30) * 1000;
        savePendingConnect(localStorage, st, deadline);
        watch(st, deadline);
      } catch (e) {
        setCn({ phase: "failed", text: e.status === 404 ? "This host doesn't offer Connect. Paste the token you were given instead (below)." : e.message });
      }
    };
    const accept = () => {
      localStorage.setItem(TOKEN_KEY, cn.token);
      infoCache = null;
      setState("Connected: a personal token is saved on this device. Use Test connection to check it.");
      setCn({ phase: "done" });
    };
    const connectBlock = () => {
      if (cn?.phase === "waiting") {
        const { st } = cn;
        return h("div", { style: { display: "grid", gap: "var(--space-2, 8px)" } },
          h("p", null, `1. In Buzz, send a direct message to ${st.bot?.name || "the host's bot"}${st.bot?.npub ? ` (${st.bot.npub})` : ""}.`),
          h("p", null, "2. Put this code in the message:"),
          h("p", { style: { fontFamily: "var(--font-mono, monospace)", fontSize: "1.6em", letterSpacing: "0.1em", userSelect: "all" } }, st.code),
          muted(cn.status === "pending_approval"
            ? "Waiting for the admin of this host to approve you. You can close Settings; come back and it picks up where it left off."
            : `Waiting for your message. You can close Settings to send it; reopen Settings afterwards and this carries on. The code works for ${Math.max(1, Math.round((cn.left ?? st.expires_in) / 60))} more minutes.`),
          h("div", null, btn("Cancel", stop, "ghost")));
      }
      if (cn?.phase === "confirm") {
        return h("div", { style: { display: "grid", gap: "var(--space-2, 8px)" } },
          h("p", null, "The bot replied with a confirmation word. Is it this one?"),
          h("p", { style: { fontSize: "1.6em", fontWeight: 600 } }, cn.st.word),
          h("div", { style: { display: "flex", gap: "var(--space-2, 8px)" } },
            btn("Yes, it matches: save", accept, "prominent"), btn("No", () => { setCn({ phase: "failed", text: "Not saved. If you did not start this, tell the admin of this host." }); }, "ghost")));
      }
      return h("div", { style: { display: "grid", gap: "var(--space-2, 8px)" } },
        cn?.phase === "failed" ? h("p", { role: "status" }, cn.text) : null,
        btn("Connect", begin, "prominent"),
        muted("Connect gets you your own token without copying anything: you send a short code to the host's bot in Buzz."));
    };
    return h("div", { className: "ui-card", style: { padding: "var(--space-panel-inset, 16px)", display: "grid", gap: "var(--space-2, 8px)" } },
      h("p", null, `Agent host: ${ORIGIN}`),
      hostName ? h("p", null, `Agents run on: ${hostName}`) : null,
      connectBlock(),
      muted("Or, if the host's admin gave you a token, paste it here (see the agent host README)."),
      label("Token", text(value, setValue, { type: "password", placeholder: "Paste token", aria: "Token" })),
      h("div", { style: { display: "flex", gap: "var(--space-2, 8px)" } },
        btn("Save", save, "prominent"), btn("Test connection", test, "subtle"), btn("Remove", clear, "ghost")),
      h("p", { role: "status" }, state),
    );
  }

  ctx.settingsCards.register({ id: "agent-host", title: `${LABEL} agents`, component: Settings });

  // ---------- hosted type ----------
  ctx.agents.register({
    id: "agent-host",
    title: LABEL,
    description: `Runs on your ${LABEL} agent host (Claude Code, Codex or OpenCode), owned by you, in the community you pick.`,
    defaults: () => ({ config: { ...DEFAULTS } }),
    summary: () => LABEL,
    Create,
    remote: {
      async provision({ name, picture, community, config }) {
        const i = await info();
        const relay = normRelay(community);
        if (!RELAY_OK.test(relay))
          throw new Error(`Can't create an agent here: the community address "${community}" isn't a wss:// relay.`);
        if (i.legacy) {
          // No /info (for example castitat-agentd): send relay_url anyway; the host accepts or refuses it with its own message.
        } else if (i.allow_any_relay === undefined) {
          // A 0.1 agent host: it serves one community and rejects relay_url.
          if (i.relay_url && relay !== normRelay(i.relay_url))
            throw new Error(`This agent host is an older version that only serves ${i.relay_url}. Upgrade it to create agents in other communities.`);
        } else if (i.allow_any_relay === false && !(i.accepted_relays || [i.relay_url]).map(normRelay).includes(relay)) {
          throw new Error(`${i.host_name || "This agent host"} is not set up for ${relay}. It accepts: ${(i.accepted_relays || [i.relay_url]).join(", ")}. Ask its owner to add this community (extra_relays, or allow_any_relay).`);
        }
        const slug = slugOf(name);
        const body = serviceConfig(slug, String(name).trim(), picture, config);
        if (i.legacy || i.allow_any_relay !== undefined) body.relay_url = relay; // where the agent registers; fixed at creation
        try {
          const r = await call("POST", "/provision", body);
          setPending(slug, r.pubkey);
          return { pubkey: r.pubkey, ...(picture ? { picture } : {}) };
        } catch (e) {
          // A retried creation: reuse the agent this device provisioned earlier, if it is still unactivated.
          const prior = pending()[slug];
          if (e.status === 409 && prior) {
            const v = await view(prior);
            if (v && v.name === slug && v.status === "provisioned") return { pubkey: prior, ...(picture ? { picture } : {}) };
          }
          throw e;
        }
      },
      async activate({ pubkey, auth }) {
        try {
          await call("POST", "/activate", { pubkey, auth }, 120000);
        } catch (e) {
          // Already activated by an earlier try that Desktop didn't see finish: fine if it's ours.
          const v = e.status === 409 ? await view(pubkey) : null;
          if (!(v && v.status === "active" && v.owner === auth[1])) throw e;
        }
        const v = await view(pubkey);
        if (v) setPending(v.name, null);
      },
      async profile({ pubkey, name, picture }) {
        // The host-side name never changes; a rename edits display_name, and the host republishes the profile.
        await call("PUT", `/agent/${pubkey}`, { display_name: String(name).trim(), ...(picture ? { avatar_url: picture } : {}) });
      },
      instructions: {
        async get({ pubkey }) {
          const v = await view(pubkey);
          if (!v) throw new Error("The agent host no longer has this agent");
          return v.config?.system_prompt || "";
        },
        async set({ pubkey, instructions }) {
          await call("PUT", `/agent/${pubkey}`, { system_prompt: instructions });
        },
      },
      async remove({ pubkey }) {
        try { await call("DELETE", `/agent/${pubkey}`); }
        catch (e) { if (e.status !== 404) throw e; }
      },
    },
  });
}
