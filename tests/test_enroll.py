"""Tests for server/enroll.py and the personal-token paths of server/agent_host.py. Offline: the bot talks to a fake
relay (FakeBot) and every Nostr event in it is really signed, so the signature check is exercised. Run:
python3 -m unittest discover tests"""
import hashlib
import json
import os
import secrets
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "server"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import agent_host as ah  # noqa: E402
import enroll  # noqa: E402
import test_agent_host as tah  # noqa: E402


def make_event(sk, content, kind=9, ts=None, channel="dm"):
    pub = ah.pubkey_of(sk)
    ts = ts or int(time.time())
    tags = [["h", channel]]
    ser = json.dumps([0, pub, ts, kind, tags, content], separators=(",", ":"), ensure_ascii=False)
    eid = hashlib.sha256(ser.encode()).hexdigest()
    sig = ah.schnorr_sign(bytes.fromhex(eid), sk).hex()
    return {"id": eid, "pubkey": pub, "created_at": ts, "kind": kind, "tags": tags, "content": content, "sig": sig}


class FakeBot:
    """Stands in for BuzzCli: a few DM channels holding signed events, and a log of what the bot said."""

    def __init__(self):
        self.chans, self.sent, self.names, self.dms, self.down = {}, [], {}, {}, False

    def dm_channels(self):
        if self.down:
            raise enroll.BotError("relay down")
        return list(self.chans)

    def messages(self, ch, since):
        return [e for e in self.chans[ch] if e["created_at"] > since]

    def send(self, ch, text):
        self.sent.append((ch, text))

    def open_dm(self, pub):
        ch = self.dms.setdefault(pub, "dm-" + pub[:8])
        self.chans.setdefault(ch, [])
        return ch

    def display_name(self, pub):
        return self.names.get(pub)

    def say(self, sk, text, ch=None, **kw):
        ch = ch or "dm-" + ah.pubkey_of(sk)[:8]
        ev = make_event(sk, text, channel=ch, **kw)
        self.chans.setdefault(ch, []).append(ev)
        return ev

    def said_to(self, ch):
        return [t for c, t in self.sent if c == ch]


class EnrollBase(tah.Base):
    def setUp(self):
        enroll.MIN_CHECK_GAP = 0
        ah.CFG.users_file.unlink(missing_ok=True)
        ah.CFG.shared_token = True
        ah.ENROLL_START_LIMIT.hits.clear()
        ah.ENROLL_POLL_LIMIT.hits.clear()
        self.bot_sk = secrets.token_hex(32)
        self.bot = FakeBot()
        self.enr = enroll.Enroller(ah.users(), self.bot, ah.pubkey_of(self.bot_sk), lambda: ah.CFG.owners,
                                   ah.schnorr_verify, "testhost")
        ah.ENROLLER = self.enr
        self.alice_sk = secrets.token_hex(32)
        self.alice = ah.pubkey_of(self.alice_sk)

    def tearDown(self):
        ah.ENROLLER = None
        enroll.MIN_CHECK_GAP = 2.0

    def connect(self, sk, text=None):
        """Plugin presses Connect, the person DMs the code, the plugin polls. Returns (start, poll)."""
        s = self.enr.start()
        self.bot.say(sk, text or f"here is my code {s['code']}")
        return s, self.enr.poll(s["id"])


class GuestListAndTokens(EnrollBase):
    def test_known_person_connects_and_the_token_works(self):
        ah.users().add(self.alice, "Alice")
        s, p = self.connect(self.alice_sk)
        self.assertEqual(p["status"], "connected")
        self.assertEqual(p["word"], s["word"])
        tok = p["token"]
        self.assertTrue(tok.startswith("bu1_"))
        self.assertEqual(self.api("GET", "/info", token=tok)[0], 200)
        # delivered once only
        again = self.enr.poll(s["id"])
        self.assertEqual(again, {"status": "connected", "expires_in": again["expires_in"], "word": s["word"], "delivered": True})
        # the bot told the person the confirmation word, in the DM the code arrived in
        said = self.bot.said_to("dm-" + self.alice[:8])
        self.assertTrue(any(s["word"] in t and "Alice" in t for t in said), said)

    def test_the_plain_token_is_never_stored(self):
        ah.users().add(self.alice, "Alice")
        _, p = self.connect(self.alice_sk)
        raw = ah.CFG.users_file.read_text()
        self.assertNotIn(p["token"], raw)
        self.assertIn(hashlib.sha256(p["token"].encode()).hexdigest(), raw)
        self.assertEqual(oct(ah.CFG.users_file.stat().st_mode & 0o777), "0o600")

    def test_code_formats_are_accepted(self):
        ah.users().add(self.alice, "Alice")
        s = self.enr.start()
        self.assertRegex(s["code"], r"^[A-Z2-9]{3}-[A-Z2-9]{3}$")
        self.bot.say(self.alice_sk, s["code"].lower().replace("-", " "))
        self.assertEqual(self.enr.poll(s["id"])["status"], "connected")

    def test_unknown_person_waits_for_the_admin_who_approves_by_dm(self):
        self.bot.names[self.alice] = "Alice"
        s, p = self.connect(self.alice_sk)
        self.assertEqual(p["status"], "pending_approval")
        self.assertNotIn("token", p)
        adm_dm = self.bot.dms[self.owner_pk]
        asked = self.bot.said_to(adm_dm)
        self.assertEqual(len(asked), 1)
        self.assertIn(enroll.to_npub(self.alice), asked[0])
        self.enr.poll(s["id"])  # asking again does not notify again
        self.assertEqual(len(self.bot.said_to(adm_dm)), 1)
        self.bot.say(self.owner_sk, f"approve {s['code']}", ch=adm_dm)
        p = self.enr.poll(s["id"])
        self.assertEqual((p["status"], bool(p.get("token"))), ("connected", True))
        self.assertEqual(ah.users().status(self.alice), "approved")
        self.assertEqual(ah.users().name(self.alice), "Alice")

    def test_deny(self):
        s, p = self.connect(self.alice_sk)
        self.bot.say(self.owner_sk, f"deny {s['code']}", ch=self.bot.dms[self.owner_pk])
        self.assertEqual(self.enr.poll(s["id"])["status"], "denied")
        self.assertIsNone(ah.users().status(self.alice))

    def test_only_an_admin_can_approve(self):
        s, _ = self.connect(self.alice_sk)
        mallory_sk = secrets.token_hex(32)
        self.bot.say(mallory_sk, f"approve {s['code']}")
        self.assertEqual(self.enr.poll(s["id"])["status"], "pending_approval")
        self.assertIsNone(ah.users().status(ah.pubkey_of(mallory_sk)))

    def test_an_owner_in_the_config_connects_without_being_added(self):
        s, p = self.connect(self.owner_sk)
        self.assertEqual(p["status"], "connected")
        self.assertEqual(ah.users().status(self.owner_pk), "approved")

    def test_revoked_person_is_refused_and_their_tokens_die(self):
        ah.users().add(self.alice, "Alice")
        _, p = self.connect(self.alice_sk)
        self.assertEqual(self.api("GET", "/info", token=p["token"])[0], 200)
        self.assertTrue(ah.users().revoke(self.alice))
        self.assertEqual(self.api("GET", "/info", token=p["token"])[0], 401)
        s, p2 = self.connect(self.alice_sk)
        self.assertEqual(p2["status"], "denied")

    def test_revoke_one_person_leaves_others(self):
        bob_sk = secrets.token_hex(32)
        for sk, n in ((self.alice_sk, "Alice"), (bob_sk, "Bob")):
            ah.users().add(ah.pubkey_of(sk), n)
        ta = self.connect(self.alice_sk)[1]["token"]
        tb = self.connect(bob_sk)[1]["token"]
        ah.users().revoke(self.alice)
        self.assertEqual(self.api("GET", "/info", token=ta)[0], 401)
        self.assertEqual(self.api("GET", "/info", token=tb)[0], 200)

    def test_shared_token_can_be_retired(self):
        self.assertEqual(self.api("GET", "/info")[0], 200)
        ah.CFG.shared_token = False
        self.assertEqual(self.api("GET", "/info")[0], 401)


class CodeSafety(EnrollBase):
    def setUp(self):
        super().setUp()
        ah.users().add(self.alice, "Alice")

    def test_forged_events_are_ignored(self):
        s = self.enr.start()
        ev = make_event(self.alice_sk, f"code {s['code']}")
        ev["sig"] = "0" * 128
        self.bot.chans["dm-x"] = [ev]
        self.assertEqual(self.enr.poll(s["id"])["status"], "waiting")
        # an event claiming to be Alice but signed by someone else
        evil = make_event(secrets.token_hex(32), f"code {s['code']}")
        evil["pubkey"] = self.alice
        self.bot.chans["dm-y"] = [evil]
        self.assertEqual(self.enr.poll(s["id"])["status"], "waiting")

    def test_a_tampered_message_is_ignored(self):
        s = self.enr.start()
        ev = make_event(self.alice_sk, "hello")
        ev["content"] = f"code {s['code']}"
        self.bot.chans["dm-z"] = [ev]
        self.assertEqual(self.enr.poll(s["id"])["status"], "waiting")

    def test_wrong_code_does_nothing(self):
        s = self.enr.start()
        self.bot.say(self.alice_sk, "ZZZ-ZZZ")
        self.assertEqual(self.enr.poll(s["id"])["status"], "waiting")

    def test_a_code_belongs_to_the_first_person_who_sends_it(self):
        bob_sk = secrets.token_hex(32)
        ah.users().add(ah.pubkey_of(bob_sk), "Bob")
        s = self.enr.start()
        self.bot.say(self.alice_sk, s["code"])
        p = self.enr.poll(s["id"])
        self.assertEqual(p["status"], "connected")
        self.bot.say(bob_sk, s["code"])
        self.assertEqual(ah.users().rows()[0]["tokens"] + ah.users().rows()[1]["tokens"], 1)

    def test_codes_expire(self):
        s = self.enr.start()
        self.enr.records[s["id"]]["expires"] = time.time() - 1
        self.bot.say(self.alice_sk, s["code"])
        self.assertEqual(self.enr.poll(s["id"])["status"], "expired")
        self.assertEqual(ah.users().rows()[0]["tokens"], 0)

    def test_the_bots_own_messages_and_other_kinds_are_ignored(self):
        s = self.enr.start()
        self.bot.say(self.bot_sk, s["code"])
        self.bot.say(self.alice_sk, s["code"], kind=1)
        self.assertEqual(self.enr.poll(s["id"])["status"], "waiting")

    def test_messages_from_before_the_code_existed_do_not_count(self):
        old = make_event(self.alice_sk, "ABC-DEF", ts=int(time.time()) - 3600)
        self.bot.chans["dm-old"] = [old]
        s = self.enr.start()
        self.assertEqual(self.enr.poll(s["id"])["status"], "waiting")

    def test_a_relay_outage_is_not_fatal(self):
        s = self.enr.start()
        self.bot.down = True
        self.assertEqual(self.enr.poll(s["id"])["status"], "waiting")
        self.bot.down = False
        self.bot.say(self.alice_sk, s["code"])
        self.assertEqual(self.enr.poll(s["id"])["status"], "connected")

    def test_the_number_of_open_codes_is_capped(self):
        for _ in range(enroll.MAX_OPEN):
            self.enr.start()
        with self.assertRaises(enroll.EnrollError) as cm:
            self.enr.start()
        self.assertEqual(cm.exception.code, 429)

    def test_no_check_when_no_code_is_open(self):
        self.bot.down = True  # would raise if it were asked
        self.enr.check()

    def test_unknown_id(self):
        with self.assertRaises(enroll.EnrollError) as cm:
            self.enr.poll("x" * 22)
        self.assertEqual(cm.exception.code, 404)


class OverHttp(EnrollBase):
    def raw(self, method, path, body=None):
        return self.api(method, path, body, token="")  # no token: the public Connect routes

    def test_connect_routes_are_public_and_work(self):
        ah.users().add(self.alice, "Alice")
        code, s = self.raw("POST", "/enroll/start")
        self.assertEqual(code, 200)
        self.assertEqual(s["bot"]["npub"], enroll.to_npub(ah.pubkey_of(self.bot_sk)))
        self.assertEqual(self.raw("GET", f"/enroll/{s['id']}")[1]["status"], "waiting")
        self.bot.say(self.alice_sk, s["code"])
        code, p = self.raw("GET", f"/enroll/{s['id']}")
        self.assertEqual((code, p["status"]), (200, "connected"))
        self.assertEqual(self.api("GET", "/info", token=p["token"])[0], 200)

    def test_without_the_bot_the_routes_say_so(self):
        ah.ENROLLER = None
        self.assertEqual(self.raw("POST", "/enroll/start")[0], 404)

    def test_start_is_rate_limited(self):
        codes = [self.raw("POST", "/enroll/start")[0] for _ in range(12)]
        self.assertEqual(codes[:10], [200] * 10)
        self.assertEqual(codes[10], 429)

    def test_unknown_id_is_404(self):
        self.assertEqual(self.raw("GET", "/enroll/" + "a" * 22)[0], 404)

    def test_other_routes_still_need_a_token(self):
        self.assertEqual(self.raw("GET", "/info")[0], 401)
        self.assertEqual(self.raw("POST", "/provision", {"name": "nope", "harness": "codex"})[0], 401)


class Isolation(EnrollBase):
    """A person with a personal token reaches only their own agents."""

    def setUp(self):
        super().setUp()
        self.bob_sk = secrets.token_hex(32)
        self.bob = ah.pubkey_of(self.bob_sk)
        for sk, n in ((self.alice_sk, "Alice"), (self.bob_sk, "Bob")):
            ah.users().add(ah.pubkey_of(sk), n)
        self.ta = self.connect(self.alice_sk)[1]["token"]
        self.tb = self.connect(self.bob_sk)[1]["token"]

    def mk(self, token, name):
        code, out = self.api("POST", "/provision", {"name": name, "harness": "codex"}, token=token)
        self.assertEqual(code, 200, out)
        return out["pubkey"]

    def test_people_only_reach_their_own_agents(self):
        pub = self.mk(self.ta, "alices-bot")
        self.assertEqual(self.api("GET", f"/agent/{pub}", token=self.ta)[0], 200)
        for method, body in (("GET", None), ("PUT", {"description": "mine now"}), ("DELETE", None)):
            self.assertEqual(self.api(method, f"/agent/{pub}", body, token=self.tb)[0], 404, method)
        self.assertEqual(self.api("POST", "/activate", {"pubkey": pub, "auth": self.auth_for(pub, self.bob_sk)}, token=self.tb)[0], 404)
        self.assertEqual(self.api("GET", f"/agent/{pub}")[0], 200)  # the admin token sees everything
        self.assertEqual(self.api("DELETE", f"/agent/{pub}", token=self.ta)[0], 200)

    def test_you_can_only_activate_for_yourself(self):
        pub = self.mk(self.ta, "alices-two")
        code, out = self.api("POST", "/activate", {"pubkey": pub, "auth": self.auth_for(pub, self.bob_sk)}, token=self.ta)
        self.assertEqual(code, 403, out)
        code, out = self.api("POST", "/activate", {"pubkey": pub, "auth": self.auth_for(pub, self.alice_sk)}, token=self.ta)
        self.assertEqual(code, 200, out)
        self.assertEqual(self.api("GET", f"/agent/{pub}", token=self.ta)[1]["owner"], self.alice)
        self.assertEqual(self.api("DELETE", f"/agent/{pub}", token=self.ta)[0], 200)

    def test_a_stranger_cannot_sign_in_a_new_owner(self):
        pub = self.mk(self.ta, "alices-three")
        outsider = secrets.token_hex(32)
        code, _ = self.api("POST", "/activate", {"pubkey": pub, "auth": self.auth_for(pub, outsider)}, token=self.ta)
        self.assertEqual(code, 403)
        self.api("DELETE", f"/agent/{pub}", token=self.ta)

    def test_the_audit_log_names_who_did_it(self):
        pub = self.mk(self.ta, "alices-four")
        self.api("DELETE", f"/agent/{pub}", token=self.ta)
        log = [json.loads(x) for x in ah.CFG.audit_path.read_text().splitlines()]
        mine = [e for e in log if e.get("pubkey") == pub]
        self.assertEqual({(e["event"], e["by"]) for e in mine}, {("provision", self.alice), ("delete", self.alice)})


class KeysAndSignatures(unittest.TestCase):
    def test_npub_round_trip(self):
        for _ in range(20):
            h = ah.pubkey_of(secrets.token_hex(32))
            self.assertEqual(enroll.to_hex_pub(enroll.to_npub(h)), h)
        self.assertEqual(enroll.to_hex_pub("A" * 64), "a" * 64)

    def test_known_npub(self):
        h = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e"
        self.assertEqual(enroll.to_npub(h), "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg")

    def test_bad_keys(self):
        for bad in ("", "npub1xx", "g" * 64, "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptx"):
            with self.assertRaises(ValueError):
                enroll.to_hex_pub(bad)

    def test_sign_then_verify(self):
        sk = secrets.token_hex(32)
        m = secrets.token_bytes(32)
        self.assertTrue(ah.schnorr_verify(bytes.fromhex(ah.pubkey_of(sk)), m, ah.schnorr_sign(m, sk)))

    def test_event_ok(self):
        ev = make_event(secrets.token_hex(32), "héllo \"quoted\" \n tab\t")
        self.assertTrue(enroll.event_ok(ev, ah.schnorr_verify))
        for key, val in (("content", "x"), ("kind", 1), ("created_at", 1), ("tags", []), ("sig", "0" * 128)):
            bad = dict(ev, **{key: val})
            self.assertFalse(enroll.event_ok(bad, ah.schnorr_verify), key)
        self.assertFalse(enroll.event_ok({"id": 1}, ah.schnorr_verify))
        self.assertFalse(enroll.event_ok("nope", ah.schnorr_verify))


if __name__ == "__main__":
    unittest.main()


class UsersConcurrencyTests(unittest.TestCase):
    def test_parallel_writers_keep_every_update(self):
        import tempfile
        import threading
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "users.json")
            pubs = ["%064x" % (i + 1) for i in range(20)]

            def work(p):
                u = enroll.Users(path)   # separate objects, as the server makes them
                u.add(p, name="n")
                u.issue_token(p)
            ts = [threading.Thread(target=work, args=(p,)) for p in pubs]
            [t.start() for t in ts]
            [t.join() for t in ts]
            rows = enroll.Users(path).rows()
            self.assertEqual(len(rows), 20)
            self.assertTrue(all(r["tokens"] == 1 for r in rows))

    def test_damaged_file_is_an_error_not_an_empty_list(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "users.json")
            with open(path, "w") as f:
                f.write("{not json")
            with self.assertRaises(enroll.EnrollError):
                enroll.Users(path).add("%064x" % 1)
            with open(path) as f:
                self.assertEqual(f.read(), "{not json")
