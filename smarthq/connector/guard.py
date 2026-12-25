"""Read-only transport guard (plan v16.3 §1.3, §1.6, §1.7.2, §1.8.1; ported from the M0 probe).

Every HTTP request on a guarded session, including each redirect hop (aiohttp runs client middlewares
per hop), is checked here before a connection is made. The library path can never send an MFA POST, a
terms acceptance or an app consent: those leave only with a single-use permit that an admin's tap
minted, bound to the exact target and the exact form body.
"""
import hmac
import re
import secrets
import ssl
import time
from urllib.parse import parse_qsl

import aiohttp
from yarl import URL

from . import pages

ACCOUNTS = ("https", "accounts.brillion.geappliances.com", 443)
API = ("https", "api.brillion.geappliances.com", 443)

# (method, authority, path regex): the library's password sign-in, token and websocket-credential reads.
ALLOWED = [
    ("GET", ACCOUNTS, r"/oauth2/auth"),
    ("POST", ACCOUNTS, r"/oauth2/g_authenticate"),
    ("GET", ACCOUNTS, r"/oauth2/g_authenticate"),
    ("POST", ACCOUNTS, r"/oauth2/token"),
    ("GET", API, r"/v1/websocket"),
]

# Named refusals, so the connector can tell what GE asked for.
NAMED = [
    ("POST", r"/oauth2/terms/accept", "needs_terms"),
    ("POST", r"/oauth2/code", "needs_consent"),
    (None, r"/account/active/redirect", "mfa_enrolment"),
    (None, r"/account/active/.*", "mfa"),
]

CHOOSER_PATH = pages.OPTIONS_PATH
SEND_A_PATH = "/account/active/security/verify/sendtotp"
SEND_B_PATH = pages.SEND_B_PATH
SEND_B_QUERY = (("emailType", "MFA_VERIFICATION"),)
VERIFY_PATH = pages.VERIFY_PATH
TERMS_PATH = "/oauth2/terms/accept"
CONSENT_PATH = "/oauth2/code"

# The app's OAuth callback (gehomesdk.clients.const.OAUTH2_REDIRECT_URI): brillion.<id>://oauth/redirect.
REDIRECT_SCHEME = "brillion.4e617a766474657344444e562b5935566e51324a"
REDIRECT_HOST, REDIRECT_PATH = "oauth", "/redirect"


def callback(location, want_state):
    """Classify a redirect Location (plan §1.7.2): ("ok", code) for our own callback carrying the state we
    sent; ("none", None) for an ordinary hop that carries no authorization result; ("bad", None) for
    anything else that carries a code or an error, or doesn't parse. Never let the library take a code
    from a foreign callback or a reply to a request we didn't make."""
    try:
        target = URL("https://" + ACCOUNTS[1] + "/").join(URL(location or ""))
        pairs = parse_qsl(target.query_string, keep_blank_values=True)
    except (ValueError, TypeError):
        return "bad", None
    keys = [k for k, _ in pairs]
    if target.scheme == REDIRECT_SCHEME:
        if (target.host != REDIRECT_HOST or target.path != REDIRECT_PATH or target.fragment
                or sorted(keys) != ["code", "state"]):
            return "bad", None
        q = dict(pairs)
        if not q["code"] or not q["state"] or not want_state:
            return "bad", None
        if not hmac.compare_digest(q["state"].encode(), want_state.encode()):
            return "bad", None
        return "ok", q["code"]
    if "code" in keys or "error" in keys:
        return "bad", None
    return "none", None


class Refused(Exception):
    def __init__(self, reason, method, host, path):
        super().__init__(f"refused {method} {host}{path}: {reason}")
        self.reason, self.method, self.host, self.path = reason, method, host, path


def authority(url):
    return (url.scheme, url.host, url.port)


def decide(method, url, has_body, rules=ALLOWED):
    """None if the request may leave, else the refusal reason."""
    auth = authority(url)
    for m, p, reason in NAMED:
        if (m is None or m == method) and re.fullmatch(p, url.path) and auth[1] == ACCOUNTS[1]:
            return reason
    if auth[0] != "https":
        return "scheme"
    if auth not in (ACCOUNTS, API):
        return "authority"
    for m, a, p in rules:
        if m == method and a == auth and re.fullmatch(p, url.path):
            if method == "GET" and has_body:
                return "body_on_get"
            return None
    return "path"


def _has_body(req):
    body = req.body
    if body is None:
        return False
    if getattr(body, "size", None) == 0:
        return False
    return body != b""


def _form_body(req):
    body = req.body
    raw = getattr(body, "_value", None)
    if raw is None and isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
    if raw is None:
        return None
    try:
        pairs = parse_qsl(bytes(raw).decode("utf-8"), keep_blank_values=True, strict_parsing=True)
    except (ValueError, UnicodeDecodeError):
        return None
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        return None
    return dict(pairs)


def _exact(req, method, path, query=()):
    url = req.url
    return (req.method == method and authority(url) == ACCOUNTS and url.path == path
            and tuple(url.query.items()) == tuple(query) and not url.fragment
            and url.raw_path == path)


class Permits:
    """The permits of one sign-in attempt (one session, one cookie jar).

    - ``chooser``: armed by a Send code tap; binds to the very next ``g_authenticate`` 302 on this session
      whose Location is exactly the chooser; the GET must be the next request, else the permit is void.
    - ``A``/``B``/``C`` (send, process, verify) and ``accept`` (terms or consent): minted one at a time by
      the sign-in code after the admin's tap, bound to the exact target, raw query and form body and a
      deadline, spent before the request leaves.
    Any other request while a permit is live, a late request or an unexpected reply locks the attempt:
    every later MFA request is refused.
    """

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.oauth_state = secrets.token_urlsafe(24)  # sent on /oauth2/auth; the callback must echo it
        self.locked = None
        self.chooser = "off"        # off | armed | bound | used | void
        self.chooser_csrf = None
        self.chooser_valid = False
        self.mfa = None
        self.used = []
        self.interstitial = None    # A's reply, validated, or why it failed
        self.code_form = None       # B's or C's reply, validated, or why it failed
        self.after_c = None         # redirect | rerender
        self.accept_page = None     # the terms/consent page seen on this attempt: {kind, csrf, fields}
        self._seq = 0
        self._bound_at = None
        self._attached = False
        self.method = "email"
        self.last_status = None
        self.retry_after = None

    def attach(self):
        if self._attached:
            raise ValueError("a Permits object belongs to one session")
        self._attached = True

    def arm_chooser(self):
        if self.chooser != "off":
            raise PermissionError("the chooser permit is single-use")
        self.chooser = "armed"

    def _ready(self):
        if self.locked:
            raise PermissionError("attempt locked: " + self.locked)
        if self.mfa is not None:
            raise PermissionError("a permit is already live")

    def _mint(self, kind, path, query, body, deadline):
        self.mfa = {"kind": kind, "path": path, "query": tuple(query), "body": dict(body), "deadline": deadline}

    def mint_send(self, deadline):
        """A: from the validated chooser, or (a resend) from the validated code page of this attempt."""
        self._ready()
        if self.code_form and not self.code_form.get("invalid"):
            csrf = self.code_form["csrf"]
        elif self.chooser == "used" and self.chooser_valid and self.chooser_csrf and "A" not in self.used:
            csrf = self.chooser_csrf
        else:
            raise PermissionError("no validated chooser or code page on this attempt")
        self.interstitial = None
        self._mint("A", SEND_A_PATH, (), {"mfaType": self.method, "_csrf": csrf}, deadline)

    def mint_process(self, deadline):
        self._ready()
        if not self.used or self.used[-1] != "A":
            raise PermissionError("B follows exactly one A")
        if not self.interstitial or self.interstitial.get("invalid"):
            raise PermissionError("A's reply was not the send page")
        self._mint("B", SEND_B_PATH, SEND_B_QUERY, {"mfaType": self.method, "_csrf": self.interstitial["csrf"]},
                   deadline)

    def mint_verify(self, code, deadline):
        self._ready()
        if "B" not in self.used:
            raise PermissionError("no code was sent on this attempt")
        if not self.code_form or self.code_form.get("invalid"):
            raise PermissionError("no validated code-entry form")
        self._mint("C", VERIFY_PATH, (), {"mfaType": self.method, "totpCode": code,
                                          "_csrf": self.code_form["csrf"]}, deadline)

    def mint_accept(self, kind, deadline):
        self._ready()
        page = self.accept_page
        if not page or page.get("kind") != kind or page.get("invalid"):
            raise PermissionError("no validated " + kind + " page on this attempt")
        path = TERMS_PATH if kind == "terms" else CONSENT_PATH
        self._mint("accept", path, (), page["body"], deadline)

    def lock(self, reason):
        self.locked = self.locked or reason
        self.mfa = None
        if self.chooser in ("armed", "bound"):
            self.chooser = "void"

    def check(self, req):
        """The permit kind this request consumes, else None."""
        self._seq += 1
        if self.locked:
            return None
        if self.chooser == "bound":
            if self._seq == self._bound_at + 1 and _exact(req, "GET", CHOOSER_PATH) and not _has_body(req):
                self.chooser = "used"
                return "chooser"
            self.chooser = "void"
            return None
        p = self.mfa
        if p is None:
            return None
        self.mfa = None  # spent before the request leaves, whatever happens next
        if self.clock() > p["deadline"]:
            self.lock("deadline")
            return None
        if _exact(req, "POST", p["path"], p["query"]) and _form_body(req) == p["body"]:
            self.used.append(p["kind"])
            return p["kind"]
        self.lock("permit_mismatch")
        return None

    async def observe(self, req, resp, tag):
        self.last_status = resp.status
        self.retry_after = resp.headers.get("Retry-After")
        if (self.chooser == "armed" and req.method == "POST" and authority(req.url) == ACCOUNTS
                and req.url.path == "/oauth2/g_authenticate"):
            ok = False
            if resp.status == 302:
                try:
                    target = URL("https://" + ACCOUNTS[1] + "/").join(URL(resp.headers.get("Location", "")))
                    ok = (authority(target) == ACCOUNTS and target.path == CHOOSER_PATH
                          and not target.query_string and not target.fragment and target.raw_path == CHOOSER_PATH)
                except ValueError:
                    ok = False
            if ok:
                self.chooser = "bound"
                self._bound_at = self._seq
            else:
                self.chooser = "void"
        html = None
        if resp.status == 200 and "html" in resp.headers.get("Content-Type", ""):
            html = await resp.text()
            if authority(req.url) == ACCOUNTS and tag != "chooser":
                found = pages.accept_form(html, str(resp.url))
                if found is not None:
                    found["terms_url"] = pages.terms_link(html) if found["kind"] == "terms" else ""
                    self.accept_page = found
        if tag == "chooser":
            methods, csrf, problems = pages.validate_observed(html, str(resp.url)) if html else ([], None, ["not html"])
            self.chooser_csrf = csrf
            self.chooser_valid = (resp.status == 200 and not problems
                                  and any(m["id"] == "email" for m in methods))
            if not self.chooser_valid:
                self.lock("chooser")
            return
        if tag == "A":
            self.interstitial = (pages.interstitial(html, self.method, str(resp.url)) if html is not None
                                 else {"invalid": f"status {resp.status}"})
            if self.interstitial.get("invalid"):
                self.lock("interstitial")
        elif tag == "B":
            self.code_form = (pages.code_form(html, self.method, str(resp.url)) if html is not None
                              else {"invalid": f"status {resp.status}"})
            if self.code_form.get("invalid"):
                self.lock("code_form")
        elif tag == "C":
            if resp.status in (301, 302, 303, 307, 308):
                self.after_c = "redirect"
                self.code_form = None
            elif html is not None and pages.locked_page(html):
                self.lock("ge_locked")
            elif html is not None:
                self.code_form = pages.code_form(html, self.method, str(resp.url))
                if self.code_form.get("invalid"):
                    self.lock("unexpected_after_code")
                else:
                    self.after_c = "rerender"
                    self.code_form["expired"] = pages.expired_page(html)
            else:
                self.lock(f"status {resp.status}")


def make_middleware(log, permits=None, rules=ALLOWED):
    async def guard(req, handler):
        tag = permits.check(req) if permits is not None else None
        if tag is None:
            reason = (permits.locked if permits is not None and permits.locked
                      and req.url.path.startswith("/account/") else None) or decide(
                req.method, req.url, _has_body(req), rules)
            if reason is not None:
                log.append(("refused", req.method, req.url.host, req.url.path, reason))
                raise Refused(reason, req.method, req.url.host, req.url.path)
            log.append(("sent", req.method, req.url.host, req.url.path))
        else:
            log.append(("sent", req.method, req.url.host, req.url.path, "permit:" + tag))
        resp = await handler(req)
        if (permits is not None and resp.status in (301, 302, 303, 307, 308)
                and authority(req.url) == ACCOUNTS):
            verdict, _ = callback(resp.headers.get("Location", ""), permits.oauth_state)
            if verdict == "bad":
                # A code (or error) we can't tie to our own callback and state: nobody may take it, neither
                # the library's redirect walk nor the connector's C/accept handling.
                resp.release()
                permits.lock("callback")
                log.append(("refused", req.method, req.url.host, req.url.path, "callback"))
                raise Refused("callback", req.method, req.url.host, req.url.path)
        if permits is not None:
            await permits.observe(req, resp, tag)
        return resp

    return guard


def make_session(*, log=None, ssl_context=None, connector=None, permits=None, timeout=None, resolver=None):
    """The one kind of HTTP session the connector uses. TLS is always verified; a Permits object belongs
    to exactly one session (and so one cookie jar). ``resolver`` is for tests (a fake GE on localhost)."""
    log = [] if log is None else log
    ctx = ssl_context or ssl.create_default_context()
    if ctx.verify_mode != ssl.CERT_REQUIRED or not ctx.check_hostname:
        raise ValueError("TLS verification must stay on")
    if permits is not None:
        permits.attach()
    conn = connector or (aiohttp.TCPConnector(ssl=ctx, resolver=resolver) if resolver is not None
                         else aiohttp.TCPConnector(ssl=ctx))
    kw = {"timeout": timeout} if timeout is not None else {}
    return aiohttp.ClientSession(connector=conn, trust_env=True, middlewares=(make_middleware(log, permits),),
                                 **kw), log
