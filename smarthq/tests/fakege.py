"""A fake GE accounts server on localhost (TLS, the real host names) and a fake hub vault, for the sign-in
tests. Ported from the M0 probe's FakeGE (pages shaped like the ones recorded in M0a′/M0b)."""
import asyncio
import contextlib
import datetime
import ipaddress
import os
import socket
import ssl
import tempfile
import threading
import time
from urllib.parse import parse_qsl

from aiohttp import web
from aiohttp.abc import AbstractResolver

from bdh_sdk import secrets as _vault
from bdh_sdk.secrets import Record, _fence

from smarthq.connector import guard

HOSTS = ["accounts.brillion.geappliances.com", "api.brillion.geappliances.com", "evil.example"]
EMAIL = "stefan.real@example.com"
PASSWORD = "hunter2-Pw"
SIG = "S" * 40
GOOD = "123456"
REDIRECT = "brillion.4e617a766474657344444e562b5935566e51324a://oauth/redirect?code=AUTHCODE77"
# GE's real reply to the code POST (M0b, 2026-12-21, fixtures/m0b_signin_shape.json): a 302 to the app's
# callback whose query carries exactly these keys, in this order. No state (the recording's authorize request
# sent none; whether GE echoes one is unknown, so echoing is the explicit "echo" mode, never the default).
RECORDED_CALLBACK_KEYS = ("code", "expires_in")
EXPIRES_IN = "600"
SECRETS = (EMAIL, PASSWORD, "CSRF1", "CSRF2", "CSRF3", "CSRF4", SIG, GOOD, "999999", "AUTHCODE77", "AUTHCODE78",
           "RT-SECRET-1", "AT-SECRET-1", "JSESS-1", "RT-SECRET-2", "AT-SECRET-2")

LOGIN_FORM = ('<form id="frmsignin" action="/oauth2/g_authenticate"><input name="_csrf" value="x">'
              '<input name="signature" value="s"></form>')
CHOOSER = f"""<html><head><title>Verify It's You - Web</title>
<script src="/resources/scripts/jquery-3.5.1.min.js"></script>
<script src="/resources/scripts/common.js"></script>
<script src="/resources/scripts/js/bootstrap-show-password.min.js"></script>
<script src="/resources/scripts/js/bootstrap.min.js"></script></head><body>
<form id="verifyOptionForm" method="post">
<input type="hidden" name="mfaType" value="">
<input type="hidden" name="_csrf" value="CSRF1">
<button type="button" class="btn" id="email_btn" name="email_btn" value="email" onclick="pick('email')">EMAIL</button>
<p>Back to sign in</p></form>
<form id="frmlogout" method="post">
<input type="hidden" name="signature" value="{SIG}"><input type="hidden" name="_csrf" value="CSRF1"></form>
<script>function pick(m){{document.getElementsByName('mfaType')[0].value=m;document.getElementById('verifyOptionForm').submit();}}</script>
</body></html>"""
INTERSTITIAL = """<html><body><form id="sendForm" method="post"
 action="/account/active/security/verify/sendtotp/process?emailType=MFA_VERIFICATION">
<input type="hidden" name="mfaType" value="MFATYPE"><input type="hidden" name="_csrf" value="CSRF2">
</form></body></html>"""
# Terms and consent pages (§1.7.2), shaped by the fields gehomesdk's handlers post (pages.py TERMS_*/CONSENT_*).
TERMS_PAGE = """<html><body><form method="post" action="/oauth2/terms/accept">
<input type="hidden" name="_csrf" value="CSRF3"><input type="hidden" name="signature" value="s">
<input type="checkbox" name="developerTerms"><input type="checkbox" name="connected_terms">
</form><a href="https://www.geappliances.com/connected-home-smart-appliances/terms">Terms</a></body></html>"""
CONSENT_PAGE = """<html><body><form id="frmsignin" method="post" action="/oauth2/code">
<input type="hidden" name="_csrf" value="CSRF4"><input type="hidden" name="signature" value="s">
<input type="hidden" name="authorized" value=""></form></body></html>"""
CODE_PAGE = """<html><body><form id="codeForm" method="post" action="/account/active/security/verify/totpcode/process">
<input type="hidden" name="mfaType" value="{mfa}"><input name="totpCode" value="{echo}">
<input type="hidden" name="_csrf" value="{csrf}"></form><p>{msg}</p></body></html>"""


def make_certs(tmp):
    pre = os.environ.get("SMARTHQ_TEST_CERTS")  # images without cryptography (the runtime) get them made outside
    if pre:
        return os.path.join(pre, "c.pem"), os.path.join(pre, "k.pem")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fake-ge")])
    now = datetime.datetime.now(datetime.timezone.utc)
    san = x509.SubjectAlternativeName([x509.DNSName(h) for h in HOSTS]
                                      + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(hours=1)).add_extension(san, False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
    cp, kp = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
    with open(cp, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(kp, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return cp, kp


class LocalResolver(AbstractResolver):
    """Every GE host name → the fake on 127.0.0.1:<port>; the URL (and the guard) still say :443."""

    connects = 0

    def __init__(self, port):
        self.port = port

    async def resolve(self, host, port=0, family=socket.AF_INET):
        LocalResolver.connects += 1
        return [{"hostname": host, "host": "127.0.0.1", "port": self.port, "family": socket.AF_INET,
                 "proto": 0, "flags": 0}]

    async def close(self):
        pass


class FakeGE:
    def __init__(self):
        self.mfa = True        # g_authenticate → the chooser (else straight to the app redirect)
        self.auth = "ok"       # ok | bad | 429
        self.a = "ok"          # ok | 500 | slow
        self.b = "ok"          # ok | slow | no_form | 429
        self.c = "ok"          # ok | locked | slow
        self.terms = False     # the no-MFA sign-in lands on GE's terms page instead of the callback
        self.after_terms = "callback"   # callback | consent | foreign: where /oauth2/auth?after=terms goes
        self.callback = "recorded"   # the OAuth callback GE sends: see CALLBACK_MODES
        self.state = None      # the state from the last /oauth2/auth
        self.refresh = []      # queued replies to refresh-token grants: 200 | 429 | 500 | 503 | 400 | "400other" | 401 | "slow" | "no_token"
        self.wss = []          # queued replies to /v1/websocket: 200 | any status
        self.ws_auth = []      # the Authorization header of each /v1/websocket read (compared, never printed)
        self.seen = []
        self.bodies = []
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", self.handle)
        self.app = app

    CALLBACK_MODES = ("recorded", "echo", "foreign", "wrong_state", "empty_state", "error", "duplicate_code",
                      "duplicate_state", "unknown_key", "empty_code", "fragment", "port", "userinfo", "malformed")

    def redirect(self):
        """GE's callback to the app, shaped per ``self.callback``. ``recorded``: exactly the recorded key set
        (code, expires_in); ``echo``: the same plus the state the authorize request sent."""
        mode, st = self.callback, self.state or ""
        base = REDIRECT + "&expires_in=" + EXPIRES_IN
        if mode == "recorded":
            return base
        if mode == "echo":
            return base + "&state=" + st
        if mode == "foreign":
            return "https://evil.example/cb?code=AUTHCODE77&expires_in=600&state=" + st
        if mode == "wrong_state":
            return base + "&state=not-the-one"
        if mode == "empty_state":
            return base + "&state="
        if mode == "error":
            return REDIRECT.split("?")[0] + "?error=access_denied&state=" + st
        if mode == "duplicate_code":
            return base + "&code=AUTHCODE78"
        if mode == "duplicate_state":
            return base + "&state=" + st + "&state=" + st
        if mode == "unknown_key":
            return base + "&scope=all"
        if mode == "empty_code":
            return REDIRECT.split("?")[0] + "?code=&expires_in=" + EXPIRES_IN
        if mode == "fragment":
            return base + "#frag"
        if mode == "port":
            return base.replace("://oauth/", "://oauth:443/")
        if mode == "userinfo":
            return base.replace("://oauth/", "://u@oauth/")
        if mode == "malformed":
            return base + "&&code"
        raise ValueError("unknown callback mode " + mode)

    def posts(self, path=None):
        return [p for m, p in self.seen if m == "POST" and (path is None or p == path)]

    def count(self, path):
        return sum(1 for _, p in self.seen if p.split("?")[0] == path)

    async def handle(self, request):
        self.seen.append((request.method, request.path_qs))
        body = dict(parse_qsl(await request.text(), keep_blank_values=True))
        self.bodies.append((request.path_qs, body))
        p = request.path
        jar_ok = request.cookies.get("JSESSIONID") == "JSESS-1"
        if p == "/oauth2/auth":
            if jar_ok and request.query.get("after") == "terms":
                if self.after_terms == "consent":
                    return web.Response(text=CONSENT_PAGE, content_type="text/html")
                if self.after_terms == "foreign":
                    raise web.HTTPFound("https://evil.example/cb?code=AUTHCODE77&state=" + (self.state or ""))
                raise web.HTTPFound(self.redirect())
            if "state" in request.query:
                self.state = request.query["state"]
            r = web.Response(text=LOGIN_FORM, content_type="text/html")
            r.set_cookie("JSESSIONID", "JSESS-1", path="/", secure=True)
            return r
        if p == "/oauth2/g_authenticate":
            if self.auth == "429":
                return web.Response(status=429, headers={"Retry-After": "120"}, text="slow down")
            if self.auth == "bad":
                return web.Response(text='<form id="frmsignin" action="/oauth2/g_authenticate">'
                                         '<input name="_csrf" value="x"><div class="error">bad</div></form>',
                                    content_type="text/html")
            if self.terms and not self.mfa:
                return web.Response(text=TERMS_PAGE, content_type="text/html")
            raise web.HTTPFound(guard.CHOOSER_PATH if self.mfa else self.redirect())
        if p == "/oauth2/terms/accept" and request.method == "POST" and jar_ok:
            raise web.HTTPFound("/oauth2/auth?after=terms")      # a hop back through the authorize step
        if p == "/oauth2/code" and request.method == "POST" and jar_ok:
            raise web.HTTPFound(self.redirect())
        if p == "/oauth2/token" and body.get("grant_type") == "refresh_token":
            r = self.refresh.pop(0) if self.refresh else 200
            if r == "slow":
                await asyncio.sleep(30)
            if r == 429:
                return web.Response(status=429, headers={"Retry-After": "7"}, text="slow down")
            if r == 400:
                return web.json_response({"error": "invalid_grant"}, status=400)
            if r == "400other":
                return web.json_response({"error": "invalid_request"}, status=400)
            if r in (401, 500, 503):
                return web.Response(status=r, text="no")
            if r == "no_token":
                return web.json_response({"token_type": "Bearer"})
            return web.json_response({"access_token": "AT-SECRET-2", "refresh_token": "RT-SECRET-2",
                                      "expires_in": 3600, "token_type": "Bearer"})
        if p == "/oauth2/token":
            return web.json_response({"access_token": "AT-SECRET-1", "refresh_token": "RT-SECRET-1",
                                      "expires_in": 3600, "token_type": "Bearer"})
        if p == "/v1/websocket":
            self.ws_auth.append(request.headers.get("Authorization", ""))
            r = self.wss.pop(0) if self.wss else 200
            if r != 200:
                return web.Response(status=r, headers={"Retry-After": "9"}, text="no")
            return web.json_response({"endpoint": "wss://api.brillion.geappliances.com/ws/xyz"})
        if not jar_ok:
            return web.Response(status=403, text="no session")
        if p == guard.CHOOSER_PATH and request.method == "GET":
            return web.Response(text=CHOOSER, content_type="text/html")
        if p == guard.SEND_A_PATH:
            if self.a == "slow":
                await asyncio.sleep(3)
            if self.a == "500":
                return web.Response(status=500, text="err")
            return web.Response(text=INTERSTITIAL.replace("MFATYPE", body.get("mfaType", "")),
                                content_type="text/html")
        if p == guard.SEND_B_PATH:
            if self.b == "slow":
                await asyncio.sleep(3)
            if self.b == "429":
                return web.Response(status=429, headers={"Retry-After": "60"}, text="slow down")
            if self.b == "no_form":
                return web.Response(text="<p>sent</p>", content_type="text/html")
            return web.Response(text=CODE_PAGE.format(echo="", csrf="CSRF3", msg="Enter the code",
                                                      mfa=body.get("mfaType", "")), content_type="text/html")
        if p == guard.VERIFY_PATH:
            code = body.get("totpCode", "")
            if self.c == "slow":
                await asyncio.sleep(3)
            if self.c == "locked":
                return web.Response(text=f"<p>Your account is locked. Code {code} rejected.</p>",
                                    content_type="text/html")
            if code == GOOD:
                raise web.HTTPFound(self.redirect())
            return web.Response(text=CODE_PAGE.format(echo=code, csrf="CSRF4", mfa=body.get("mfaType", ""),
                                                      msg=f"Invalid code {code}"), content_type="text/html")
        return web.Response(status=404)


class FakeVault:
    """The hub's side, with the hub's fenced-write rule (bdh_sdk.secrets._fence)."""

    def __init__(self, email=EMAIL, password=PASSWORD, cred_rev="c1", fenced=True):
        self.email, self.password, self.cred_rev = email, password, cred_rev
        self.fenced = fenced
        self.data, self.revs = {}, {}
        self.writes = []
        self.fail_writes = 0
        self.fail_reads = 0
        self.fail_records = 0   # session-record reads that fail (the hub busy)
        self.between_reads = None
        # The hub's install-row lock (broker/rpc.py _while_installed): every vault RPC takes it, and a tap
        # holds it while its hook runs. None: no row lock modelled.
        self.row = None
        self.row_timeout = 6.0
        self.row_waits = []     # (rpc, seconds waited) for each RPC that found the row held
        self.waiting = threading.Event()

    @contextlib.contextmanager
    def _row(self, rpc):
        if self.row is None:
            yield
            return
        t0 = time.monotonic()
        if not self.row.acquire(blocking=False):
            self.waiting.set()
            got = self.row.acquire(timeout=self.row_timeout)
            self.row_waits.append((rpc, time.monotonic() - t0))
            if not got:
                raise OSError("install row lock timeout")
        try:
            yield
        finally:
            self.row.release()

    def creds(self):
        with self._row("creds"):
            return self._creds()

    def _creds(self):
        """The hub's two reads (password record, email setting) through the connector's consistency rule;
        ``between_reads`` runs after each email read, so a test can land a Settings save there."""
        if not self.fenced:
            raise _vault.Unsupported("old hub")
        if self.fail_reads:
            self.fail_reads -= 1
            raise OSError("hub busy")
        from smarthq.connector.signin import consistent_creds

        def email():
            e = self.email
            if self.between_reads is not None:
                self.between_reads(self)
            return e
        return consistent_creds(lambda: Record(self.password, None, self.cred_rev), email)

    def save(self, email=None, password=None):
        """A Settings save: new values and a new cred_rev."""
        self.saves = getattr(self, "saves", 0) + 1
        if email is not None:
            self.email = email
        if password is not None:
            self.password = password
        self.cred_rev = f"c{self.saves + 1}"

    def record(self, name):
        with self._row("record"):
            return self._record(name)

    def _record(self, name):
        if not self.fenced:
            raise _vault.Unsupported("old hub")
        if self.fail_records:
            self.fail_records -= 1
            raise OSError("hub busy")
        return Record(self.data.get(name), self.revs.get(name), self.cred_rev)

    def write(self, name, value, rev, cred_rev):
        with self._row("write"):
            return self._write(name, value, rev, cred_rev)

    def _write(self, name, value, rev, cred_rev):
        if not self.fenced:
            raise _vault.Unsupported("old hub")
        self.writes.append((name, rev, cred_rev))
        if self.fail_writes:
            self.fail_writes -= 1
            raise OSError("hub busy")
        return _fence(self.data, self.revs, name, value, rev, cred_rev, self.cred_rev)


class Server:
    """Start and stop a FakeGE on an ephemeral port; ``session_kw()`` for the connector's sessions."""

    _certs = None

    def __init__(self):
        if Server._certs is None:
            Server._certs = make_certs(tempfile.mkdtemp())
        self.cert, self.key = Server._certs
        self.fake = FakeGE()

    async def start(self):
        sctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        sctx.load_cert_chain(self.cert, self.key)
        self.runner = web.AppRunner(self.fake.app)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0, ssl_context=sctx)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        await self.runner.cleanup()

    def session_kw(self):
        ctx = ssl.create_default_context()
        ctx.load_verify_locations(self.cert)
        return {"ssl_context": ctx, "resolver": LocalResolver(self.port)}
