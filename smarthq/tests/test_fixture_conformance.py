"""The fake GE's sign-in replies keep the shape GE really sent (M0b recording, fixtures/m0b_signin_shape.json).

The 0.1.0b2 fake sent a callback of code + state while GE's real reply to the code POST carries code +
expires_in, so no test or gate ever saw the real shape and the first live Verify was rejected (M6, issue #7).
This test ties the fake's default to the recording: change one without the other and it fails."""
import json
import os
import unittest
from urllib.parse import parse_qsl, urlsplit

from smarthq.connector import guard
from smarthq.tests import fakege as fg

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "m0b_signin_shape.json")


def recorded():
    with open(FIX, encoding="utf-8") as f:
        return json.load(f)["pages"]


def page(pages, method, path):
    hits = [p for p in pages if p["method"] == method and p["path"] == path]
    assert len(hits) == 1, (method, path)
    return hits[0]


class FixtureConformance(unittest.TestCase):
    def test_the_recording_has_no_values(self):
        with open(FIX, encoding="utf-8") as f:
            raw = f.read()
        for s in fg.SECRETS + ("AUTHCODE", "csrf", "@"):
            self.assertNotIn(s, raw)

    def test_code_post_callback_matches_the_recording(self):
        rec = page(recorded(), "POST", guard.VERIFY_PATH)
        self.assertEqual(rec["status"], 302)
        fake = fg.FakeGE()
        fake.state = "S-from-authorize"
        self.assertEqual(fake.callback, "recorded", "the default is the recorded shape")
        loc = urlsplit(fake.redirect())
        self.assertEqual(loc.scheme, guard.REDIRECT_SCHEME)
        self.assertEqual(loc.netloc, rec["location"]["host"])
        self.assertEqual(loc.path, rec["location"]["path"])
        self.assertEqual([k for k, _ in parse_qsl(loc.query)], rec["location"]["query_keys"])
        self.assertEqual(tuple(rec["location"]["query_keys"]), fg.RECORDED_CALLBACK_KEYS)
        self.assertNotIn("state", rec["location"]["query_keys"])
        self.assertFalse(loc.fragment)

    def test_echo_mode_is_the_recording_plus_state(self):
        rec = page(recorded(), "POST", guard.VERIFY_PATH)
        fake = fg.FakeGE()
        fake.state, fake.callback = "S-from-authorize", "echo"
        keys = [k for k, _ in parse_qsl(urlsplit(fake.redirect()).query)]
        self.assertEqual(keys, rec["location"]["query_keys"] + ["state"])

    def test_the_recorded_callback_passes_the_guard_only_as_a_direct_reply(self):
        fake = fg.FakeGE()
        fake.state = "S"
        self.assertEqual(guard.classify(fake.redirect(), "S", stateless_ok=True).verdict, "ok")
        self.assertEqual(guard.classify(fake.redirect(), "S").verdict, "bad")

    def test_password_post_redirects_to_the_recorded_chooser(self):
        rec = page(recorded(), "POST", "/oauth2/g_authenticate")
        self.assertEqual((rec["status"], rec["location"]["host"], rec["location"]["query_keys"]), (302, None, []))
        self.assertEqual(rec["location"]["path"], guard.CHOOSER_PATH)

    def test_the_recorded_targets_are_the_guards(self):
        pages = recorded()
        self.assertEqual(page(pages, "POST", guard.SEND_A_PATH)["status"], 200)
        b = page(pages, "POST", guard.SEND_B_PATH)
        self.assertEqual(b["query_keys"], [k for k, _ in guard.SEND_B_QUERY])
        auth = page(pages, "GET", "/oauth2/auth")
        self.assertNotIn("code_challenge", auth["query_keys"], "no PKCE (b3 ruling 2)")


if __name__ == "__main__":
    unittest.main()
