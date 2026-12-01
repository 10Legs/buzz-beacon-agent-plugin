#!/usr/bin/env node
// publish-profile.mjs — publish an agent's kind:0 profile (self-signed)
// carrying the owner NIP-OA auth tag. This is what makes the Buzz Desktop
// agent directory trust the agent's kind:30177 record.
//
// Usage: BUZZ_AGENT_SEC=<agent-key-hex> node publish-profile.mjs --relay ws://... \
//   --authtag-file ~/buzz/secrets/<name>.authtag \
//   --name 'Display Name' --about '...' [--picture URL]
//
// The agent's NIP-42 auth event carries its auth tag — without it the relay
// rejects the connection for non-member (agent) keys.
import { finalizeEvent } from "nostr-tools";
import WebSocket from "ws";
import { readFileSync } from "node:fs";

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--relay") out.relay = argv[++i];
    else if (argv[i] === "--authtag-file") out.authtagFile = argv[++i];
    else if (argv[i] === "--name") out.name = argv[++i];
    else if (argv[i] === "--about") out.about = argv[++i];
    else if (argv[i] === "--picture") out.picture = argv[++i];
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
const fail = (m) => { console.error(`error: ${m}`); process.exit(1); };
if (!args.relay || !args.authtagFile || !args.name) fail("--relay, --authtag-file, --name required");

let secHex = process.env.BUZZ_AGENT_SEC ?? "";
if (!secHex) fail("BUZZ_AGENT_SEC required");
secHex = Uint8Array.from(secHex.trim().match(/.{2}/g).map((h) => parseInt(h, 16)));

const authtag = JSON.parse(readFileSync(args.authtagFile, "utf8").trim());
if (authtag[0] !== "auth" || authtag.length !== 4) fail("malformed authtag file");

const content = { name: args.name, about: args.about ?? "" };
if (args.picture) content.picture = args.picture;

const event = finalizeEvent(
  {
    kind: 0,
    created_at: Math.floor(Date.now() / 1000),
    tags: [authtag],
    content: JSON.stringify(content),
  },
  secHex,
);

const ws = new WebSocket(args.relay);
const timeout = setTimeout(() => fail("relay publish timed out"), 20000);
let sentEvent = false;

ws.on("error", (e) => fail(`websocket error: ${e.message}`));
ws.on("message", (data) => {
  let msg;
  try { msg = JSON.parse(data.toString()); } catch { return; }
  const [type] = msg;
  if (type === "AUTH" && msg[1]) {
    const authEvent = finalizeEvent(
      {
        kind: 22242,
        created_at: Math.floor(Date.now() / 1000),
        tags: [["relay", args.relay], ["challenge", msg[1]], authtag],
        content: "",
      },
      secHex,
    );
    ws.send(JSON.stringify(["AUTH", authEvent]));
    if (!sentEvent) {
      sentEvent = true;
      ws.send(JSON.stringify(["EVENT", event]));
    }
    return;
  }
  if (type === "OK" && msg[1] === event.id) {
    clearTimeout(timeout);
    if (msg[2]) {
      console.log(`published kind:0 profile for ${args.name}: ${event.id}`);
      process.exit(0);
    } else if (/auth/i.test(msg[3] ?? "")) {
      sentEvent = false;
    } else {
      fail(`relay rejected: ${msg[3] ?? "unknown"}`);
    }
  }
  if (type === "NOTICE") console.error(`relay notice: ${msg[1]}`);
});
ws.on("close", () => { if (!sentEvent) fail("closed before publish"); });
