"""The transport guard, the websocket frame guard and the hub hooks (plan v16.3 §1.3, §1.6, §1.7)."""
import json
import time
import unittest

from yarl import URL

from bdh_sdk import appliances as ap
from bdh_sdk.identity import HubUser

from smarthq import connector
from smarthq.connector import client, guard

ACC = "https://accounts.brillion.geappliances.com"
API = "https://api.brillion.geappliances.com"


class DecideTests(unittest.TestCase):
    def test_library_reads_allowed(self):
        for m, u in (("GET", ACC + "/oauth2/auth"), ("POST", ACC + "/oauth2/g_authenticate"),
                     ("POST", ACC + "/oauth2/token"), ("GET", API + "/v1/websocket")):
            self.assertIsNone(guard.decide(m, URL(u), m == "POST"), u)

    def test_named_refusals(self):
        self.assertEqual(guard.decide("GET", URL(ACC + guard.CHOOSER_PATH), False), "mfa")
        self.assertEqual(guard.decide("POST", URL(ACC + guard.SEND_A_PATH), True), "mfa")
        self.assertEqual(guard.decide("GET", URL(ACC + "/account/active/redirect"), False), "mfa_enrolment")
        self.assertEqual(guard.decide("POST", URL(ACC + "/oauth2/terms/accept"), True), "needs_terms")
        self.assertEqual(guard.decide("POST", URL(ACC + "/oauth2/code"), True), "needs_consent")

    def test_everything_else_refused(self):
        self.assertEqual(guard.decide("GET", URL("http://accounts.brillion.geappliances.com/oauth2/auth"), False),
                         "scheme")
        self.assertEqual(guard.decide("GET", URL("https://evil.example/oauth2/auth"), False), "authority")
        self.assertEqual(guard.decide("GET", URL(ACC + ":8443/oauth2/auth"), False), "authority")
        self.assertEqual(guard.decide("POST", URL(API + "/v1/appliance/D828C9000001/erd/0x2000"), True), "path")
        self.assertEqual(guard.decide("GET", URL(ACC + "/oauth2/auth"), True), "body_on_get")

    def test_tls_must_verify(self):
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with self.assertRaises(ValueError):
            guard.make_session(ssl_context=ctx)


class PermitTests(unittest.TestCase):
    def test_order(self):
        p = guard.Permits()
        with self.assertRaises(PermissionError):
            p.mint_send(time.monotonic() + 10)  # no validated chooser
        with self.assertRaises(PermissionError):
            p.mint_process(time.monotonic() + 10)  # B follows exactly one A
        with self.assertRaises(PermissionError):
            p.mint_verify("123456", time.monotonic() + 10)  # no code was sent
        with self.assertRaises(PermissionError):
            p.mint_accept("terms", time.monotonic() + 10)
        p.arm_chooser()
        with self.assertRaises(PermissionError):
            p.arm_chooser()

    def test_lock_refuses_later_permits(self):
        p = guard.Permits()
        p.chooser, p.chooser_valid, p.chooser_csrf = "used", True, "CSRF1"
        p.lock("unexpected")
        with self.assertRaises(PermissionError):
            p.mint_send(time.monotonic() + 10)

    def test_b_is_the_exact_gehomesdk_target(self):
        self.assertEqual(guard.SEND_B_PATH, "/account/active/security/verify/sendtotp/process")
        self.assertEqual(guard.SEND_B_QUERY, (("emailType", "MFA_VERIFICATION"),))
        self.assertEqual(guard.VERIFY_PATH, "/account/active/security/verify/totpcode/process")


class CallbackTests(unittest.TestCase):
    CB = guard.REDIRECT_SCHEME + "://oauth/redirect"

    def test_ours_with_our_state(self):
        self.assertEqual(guard.callback(self.CB + "?code=c1&state=s1", "s1"), ("ok", "c1"))
        self.assertEqual(guard.callback(self.CB + "?state=s1&code=c1", "s1"), ("ok", "c1"))

    def test_rejected(self):
        for loc in (self.CB + "?code=c1", self.CB + "?code=c1&state=s2", self.CB + "?code=&state=s1",
                    self.CB + "?code=c1&state=s1&state=s1", self.CB + "?code=c1&code=c2&state=s1",
                    self.CB + "?code=c1&state=s1&x=1", self.CB + "?code=c1&state=s1#f",
                    guard.REDIRECT_SCHEME + "://evil/redirect?code=c1&state=s1",
                    guard.REDIRECT_SCHEME + "://oauth/other?code=c1&state=s1",
                    self.CB + "?error=access_denied&state=s1",
                    "https://evil.example/cb?code=c1&state=s1", "/oauth2/auth?code=c1",
                    "/oauth2/auth?error=x"):
            self.assertEqual(guard.callback(loc, "s1"), ("bad", None), loc)
        self.assertEqual(guard.callback(self.CB + "?code=c1&state=", ""), ("bad", None))

    def test_ordinary_hops(self):
        for loc in ("/oauth2/auth?client_id=x&response_type=code", guard.CHOOSER_PATH, "",
                    ACC + "/oauth2/auth"):
            self.assertEqual(guard.callback(loc, "s1"), ("none", None), loc)


class FrameTests(unittest.TestCase):
    MAC = "D828C9000001"

    def test_allowed(self):
        known = {self.MAC}
        for msg in ({"kind": "websocket#ping", "id": "keepalive-ping", "action": "ping"},
                    {"kind": "websocket#subscribe", "action": "subscribe", "resources": ["/appliance/*/erd/*"]},
                    {"kind": "websocket#api", "action": "api", "host": client.API_HOST, "method": "GET",
                     "path": "/v1/appliance", "id": "List-appliances"},
                    {"kind": "websocket#api", "action": "api", "host": client.API_HOST, "method": "GET",
                     "path": f"/v1/appliance/{self.MAC}/erd", "id": f"{self.MAC}-allErd"}):
            self.assertIsNone(client.check_frame(msg, known), msg)

    def test_refused(self):
        known = {self.MAC}
        api = {"kind": "websocket#api", "action": "api", "host": client.API_HOST, "method": "GET",
               "path": "/v1/appliance", "id": "List-appliances"}
        self.assertEqual(client.check_frame(dict(api, method="POST"), known), "api_method_or_host")
        self.assertEqual(client.check_frame(dict(api, body={}), known), "api_fields")
        self.assertEqual(client.check_frame(dict(api, path="/v1/appliance/D828C9000009/erd",
                                                 id="D828C9000009-allErd"), known), "api_path")
        self.assertEqual(client.check_frame(dict(api, path=f"/v1/appliance/{self.MAC}/erd/0x2000"), known),
                         "api_path")
        self.assertEqual(client.check_frame({"kind": "websocket#erd", "action": "set"}, known), "kind")
        self.assertEqual(client.check_frame("x", known), "not_a_dict")

    def test_parse(self):
        delta = json.dumps({"kind": "publish#erd", "item": {"applianceId": "d828c9000001", "erd": "0x2000",
                                                            "value": "04", "time": "t"}})
        self.assertEqual(client.parse(delta, 3), [("delta", 3, "D828C9000001", "0x2000", "04", "t")])
        lst = json.dumps({"kind": "websocket#api", "id": "List-appliances", "success": True, "code": 200,
                          "body": {"kind": "appliance#applianceList", "items": [{"applianceId": "X"}, 5]}})
        self.assertEqual(client.parse(lst, 1), [("list", 1, [{"applianceId": "X"}])])
        self.assertEqual(client.parse("not json", 1), [])
        bad = json.dumps({"kind": "websocket#api", "id": "List-appliances", "success": False, "body": {}})
        self.assertEqual(client.parse(bad, 1), [])


class HookTests(unittest.TestCase):
    def test_only_signed_admins(self):
        for user in (HubUser("guest"), HubUser("admin", is_staff=True), HubUser("admin", is_staff=True, uid=0),
                     type("U", (), {"is_staff": 1, "uid": 5})(), type("U", (), {"is_staff": True, "uid": True})()):
            with self.assertRaises(PermissionError):
                connector.account(user, "c1")
            with self.assertRaises(PermissionError):
                connector.accept("x", user, "c1", time.time() * 1000 + 10000, action="mfa_send")

    def test_bad_action_pairing(self):
        admin = HubUser("admin", is_staff=True, uid=1)
        with self.assertRaises(ValueError):
            connector.accept("x", admin, "c1", time.time() * 1000 + 10000, action="mfa_send", code="123456")
        with self.assertRaises(ValueError):
            connector.accept("x", admin, "c1", time.time() * 1000 + 10000, action="mfa_verify")

    def test_past_deadline_is_stale_without_the_worker(self):
        from smarthq.connector import worker
        admin = HubUser("admin", is_staff=True, uid=1)
        res = connector.accept("x", admin, "c1", time.time() * 1000 - 1, action="mfa_send")
        self.assertIsInstance(res, ap.AccountResult)
        self.assertEqual(res.outcome, "stale")
        self.assertIsNone(worker._worker, "no worker started for a stale tap")

    def test_no_execute(self):
        self.assertFalse(hasattr(connector, "execute"))


if __name__ == "__main__":
    unittest.main()
