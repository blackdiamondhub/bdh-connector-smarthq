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


class _Body:
    def __init__(self, raw):
        self._value = raw
        self.size = len(raw)


class _Req:
    def __init__(self, method, url, body=None):
        self.method, self.url = method, URL(url)
        self.body = _Body(body.encode()) if body is not None else None


class _Resp:
    def __init__(self, status, location=None):
        self.status = status
        self.headers = {"Location": location} if location is not None else {}
        self.url = URL(ACC + "/x")
        self.released = False

    def release(self):
        self.released = True

    async def text(self):
        return ""


class DirectReplyTests(unittest.IsolatedAsyncioTestCase):
    """b3 ruling 1: a state-less callback only on the direct, unfollowed reply to this attempt's own Verify or
    Accept POST that consumed its permit, or to its own password POST; bound to that one response."""

    CB = guard.REDIRECT_SCHEME + "://oauth/redirect?code=c1&expires_in=600"

    def setUp(self):
        self.log, self.p = [], guard.Permits()
        self.mw = guard.make_middleware(self.log, self.p)

    async def send(self, req, resp):
        async def handler(_req):
            return resp
        return await self.mw(req, handler)

    def arm(self, kind, path):
        body = {"mfaType": "email", "totpCode": "123456", "_csrf": "K"} if kind == "C" else {"_csrf": "K"}
        self.p.used = ["A", "B"]
        self.p._mint(kind, path, (), body, time.monotonic() + 30)
        return "&".join(f"{k}={v}" for k, v in body.items())

    async def test_verify_direct_reply_is_bound_to_that_request(self):
        raw = self.arm("C", guard.VERIFY_PATH)
        await self.send(_Req("POST", ACC + guard.VERIFY_PATH, raw), _Resp(302, self.CB))
        self.assertIsNone(self.p.locked)
        self.assertFalse(self.p.claim_direct("accept", self.CB), "the wrong request")

    async def test_verify_direct_reply_claim(self):
        raw = self.arm("C", guard.VERIFY_PATH)
        await self.send(_Req("POST", ACC + guard.VERIFY_PATH, raw), _Resp(302, self.CB))
        self.assertFalse(self.p.claim_direct("C", self.CB + "&x=1"), "another Location")
        raw = self.arm("C", guard.VERIFY_PATH)
        await self.send(_Req("POST", ACC + guard.VERIFY_PATH, raw), _Resp(302, self.CB))
        self.assertTrue(self.p.claim_direct("C", self.CB))
        self.assertFalse(self.p.claim_direct("C", self.CB), "single use")

    async def test_accept_direct_reply_is_taken(self):
        raw = self.arm("accept", guard.CONSENT_PATH)
        await self.send(_Req("POST", ACC + guard.CONSENT_PATH, raw), _Resp(302, self.CB))
        self.assertTrue(self.p.claim_direct("accept", self.CB))

    async def test_a_later_request_unbinds_it(self):
        raw = self.arm("C", guard.VERIFY_PATH)
        await self.send(_Req("POST", ACC + guard.VERIFY_PATH, raw), _Resp(302, self.CB))
        await self.send(_Req("GET", ACC + "/oauth2/auth"), _Resp(200))
        self.assertFalse(self.p.claim_direct("C", self.CB))

    async def test_wrong_state_on_an_eligible_post_is_refused(self):
        raw = self.arm("C", guard.VERIFY_PATH)
        with self.assertRaises(guard.Refused) as cm:
            await self.send(_Req("POST", ACC + guard.VERIFY_PATH, raw), _Resp(302, self.CB + "&state=nope"))
        self.assertEqual((cm.exception.reason, cm.exception.detail), ("callback", "wrong_state"))
        self.assertEqual(self.p.locked, "callback")
        self.assertIsNone(self.p.direct)

    async def test_a_permit_mismatch_is_not_eligible(self):
        self.arm("C", guard.VERIFY_PATH)
        with self.assertRaises(guard.Refused) as cm:   # the body differs: the permit isn't consumed
            await self.send(_Req("POST", ACC + guard.VERIFY_PATH, "mfaType=email&totpCode=9&_csrf=K"),
                            _Resp(302, self.CB))
        self.assertEqual(cm.exception.reason, "permit_mismatch")
        self.assertIsNone(self.p.direct)

    async def test_other_requests_are_not_eligible(self):
        for req in (_Req("GET", ACC + "/oauth2/auth"),                          # a followed hop
                    _Req("GET", ACC + "/oauth2/g_authenticate"),
                    _Req("POST", ACC + "/oauth2/token", "grant_type=x")):
            with self.subTest(path=str(req.url), method=req.method):
                self.setUp()
                with self.assertRaises(guard.Refused) as cm:
                    await self.send(req, _Resp(302, self.CB))
                self.assertEqual(cm.exception.detail, "no_state")

    async def test_send_replies_are_not_eligible(self):
        raw = self.arm("A", guard.SEND_A_PATH)
        with self.assertRaises(guard.Refused) as cm:
            await self.send(_Req("POST", ACC + guard.SEND_A_PATH, raw), _Resp(302, self.CB))
        self.assertEqual(cm.exception.detail, "no_state")

    async def test_password_post_first_only(self):
        await self.send(_Req("POST", ACC + "/oauth2/g_authenticate", "username=u"), _Resp(302, self.CB))
        self.assertTrue(self.p.bound_code("c1"))
        self.assertFalse(self.p.bound_code("c2"), "only the code of that response")
        with self.assertRaises(guard.Refused) as cm:
            await self.send(_Req("POST", ACC + "/oauth2/g_authenticate", "username=u"), _Resp(302, self.CB))
        self.assertEqual(cm.exception.detail, "no_state")

    async def test_another_attempt_cannot_claim_it(self):
        raw = self.arm("C", guard.VERIFY_PATH)
        await self.send(_Req("POST", ACC + guard.VERIFY_PATH, raw), _Resp(302, self.CB))
        other = guard.Permits()
        self.assertFalse(other.claim_direct("C", self.CB), "the wrong attempt")
        self.assertFalse(other.bound_code("c1"))

    async def test_log_has_names_not_values(self):
        raw = self.arm("C", guard.VERIFY_PATH)
        with self.assertRaises(guard.Refused):
            await self.send(_Req("POST", ACC + guard.VERIFY_PATH, raw), _Resp(302, self.CB + "&zz=SECRET"))
        self.assertNotIn("SECRET", repr(self.log))
        self.assertNotIn("c1", repr(self.log))
        self.assertIn(("refused", "POST", "accounts.brillion.geappliances.com", guard.VERIFY_PATH, "callback",
                       "unknown_key", "code", "expires_in", "unknown"), self.log)


class CallbackTests(unittest.TestCase):
    CB = guard.REDIRECT_SCHEME + "://oauth/redirect"

    def test_ours_with_our_state(self):
        self.assertEqual(guard.callback(self.CB + "?code=c1&state=s1", "s1"), ("ok", "c1"))
        self.assertEqual(guard.callback(self.CB + "?state=s1&code=c1", "s1"), ("ok", "c1"))

    def test_real_shape_with_and_without_state(self):
        """GE's recorded reply (code, expires_in): ok with our state; without one only when the caller
        passes stateless_ok for that one response; expires_in never decides anything."""
        real = self.CB + "?code=c1&expires_in=600"
        self.assertEqual(guard.callback(real + "&state=s1", "s1"), ("ok", "c1"))
        self.assertEqual(guard.callback(real, "s1"), ("bad", None))
        self.assertEqual(guard.classify(real, "s1").reason, "no_state")
        v = guard.classify(real, "s1", stateless_ok=True)
        self.assertEqual((v.verdict, v.code, v.reason, v.keys), ("ok", "c1", "ok_stateless", ("code", "expires_in")))
        for exp in ("", "x", "-1", "99999999999999999999"):
            self.assertEqual(guard.callback(self.CB + "?code=c1&expires_in=" + exp, "s1", stateless_ok=True),
                             ("ok", "c1"), exp)

    def test_a_present_state_never_falls_back_to_the_stateless_rule(self):
        for q, why in (("?code=c1&expires_in=600&state=s2", "wrong_state"),
                       ("?code=c1&expires_in=600&state=", "empty_state"),
                       ("?code=c1&state=s1&state=s1", "duplicate_key"),
                       ("?code=c1&state=s1&state=s2", "duplicate_key")):
            v = guard.classify(self.CB + q, "s1", stateless_ok=True)
            self.assertEqual((v.verdict, v.reason), ("bad", why), q)
        self.assertEqual(guard.classify(self.CB + "?code=c1&state=s1", "", stateless_ok=True).verdict, "bad")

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

    def test_parser_rejects_with_a_fixed_reason(self):
        real = "?code=c1&expires_in=600"
        cases = {
            self.CB + real + "&code=c2": "duplicate_key",
            self.CB + "?code=c1&c%6Fde=c2&expires_in=600": "duplicate_key",
            self.CB + real + "&expires_in=600": "duplicate_key",
            self.CB + real + "&scope=x": "unknown_key",
            self.CB + real + "&error=x": "error_key",
            self.CB + "?code=&expires_in=600": "no_code",
            self.CB + "?expires_in=600": "no_code",
            self.CB + real + "#f": "fragment",
            self.CB + real + "&&x": "malformed_query",
            self.CB + "?code": "malformed_query",
            guard.REDIRECT_SCHEME + "://u@oauth/redirect" + real: "address",
            guard.REDIRECT_SCHEME + "://oauth:443/redirect" + real: "address",
            guard.REDIRECT_SCHEME + "://OAUTH/redirect" + real: "address",
            guard.REDIRECT_SCHEME.upper() + "://oauth/redirect" + real: "address",
            guard.REDIRECT_SCHEME + "://oauth/redirect/" + real: "address",
            guard.REDIRECT_SCHEME + "://oauth/redirect": "address",
            "https://evil.example/cb" + real: "foreign",
            "/oauth2/auth?error=x": "foreign",
        }
        for loc, why in cases.items():
            v = guard.classify(loc, "s1", stateless_ok=True)
            self.assertEqual((v.verdict, v.code, v.reason), ("bad", None, why), loc)
        self.assertEqual(guard.classify(self.CB + "?", "s1", stateless_ok=True).verdict, "bad")

    def test_log_keys_are_names_only(self):
        v = guard.classify(self.CB + "?code=SECRET&expires_in=600&scope=SECRET2&x%40y=1", "s1", stateless_ok=True)
        self.assertEqual(v.keys, ("code", "expires_in", "unknown", "unknown"))
        self.assertNotIn("SECRET", repr((v.reason, v.keys)))

    def test_ordinary_hops(self):
        for loc in ("/oauth2/auth?client_id=x&response_type=code", guard.CHOOSER_PATH, "",
                    ACC + "/oauth2/auth"):
            self.assertEqual(guard.callback(loc, "s1"), ("none", None), loc)
            self.assertEqual(guard.callback(loc, "s1", stateless_ok=True), ("none", None), loc)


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
