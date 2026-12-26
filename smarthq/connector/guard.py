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


CALLBACK_PREFIX = REDIRECT_SCHEME + "://" + REDIRECT_HOST + REDIRECT_PATH + "?"
CALLBACK_KEYS = frozenset({"code", "state", "expires_in"})   # GE's real reply to C: code + expires_in (M0b)
LOG_KEYS = CALLBACK_KEYS | {"error"}                         # key names a log line may carry; others: "unknown"


class Verdict(tuple):
    """(verdict, code) plus a fixed ``reason`` and the Location's query key names (``keys``, already reduced
    to LOG_KEYS or "unknown"): never a value, never the Location itself."""

    def __new__(cls, verdict, code, reason, keys=()):
        self = super().__new__(cls, (verdict, code))
        self.verdict, self.code, self.reason, self.keys = verdict, code, reason, tuple(keys)
        return self


def log_keys(names):
    return tuple(n if n in LOG_KEYS else "unknown" for n in names)


def classify(location, want_state, stateless_ok=False):
    """Classify a redirect Location (plan §1.7.2, b3 rulings). ``ok`` for our own callback, at exactly
    ``brillion.<id>://oauth/redirect`` (no userinfo, port or fragment), whose raw query parses strictly with
    no duplicate decoded key, has only {code, state, expires_in}, exactly one non-empty code, and either the
    state we sent or, only when the caller passes ``stateless_ok`` for this one response, no state at all.
    A wrong, empty or duplicate state is ``bad`` whatever ``stateless_ok`` says. ``expires_in`` plays no
    part in the verdict. ``none`` for an ordinary hop carrying no authorization result; ``bad`` for
    anything else that carries a code or an error, or doesn't parse."""
    loc = location or ""
    if not isinstance(loc, str):
        return Verdict("bad", None, "unparsable")
    if loc.startswith(CALLBACK_PREFIX):
        raw = loc[len(CALLBACK_PREFIX):]
        if "#" in raw:
            return Verdict("bad", None, "fragment")
        try:
            pairs = parse_qsl(raw, keep_blank_values=True, strict_parsing=True)
        except (ValueError, UnicodeDecodeError):
            return Verdict("bad", None, "malformed_query")
        names = [k for k, _ in pairs]
        keys = log_keys(names)
        if len(names) != len(set(names)):
            return Verdict("bad", None, "duplicate_key", keys)
        if "error" in names:
            return Verdict("bad", None, "error_key", keys)
        if not set(names) <= CALLBACK_KEYS:
            return Verdict("bad", None, "unknown_key", keys)
        q = dict(pairs)
        if not q.get("code"):
            return Verdict("bad", None, "no_code", keys)
        if "state" in q:
            if not q["state"] or not want_state:
                return Verdict("bad", None, "empty_state", keys)
            if not hmac.compare_digest(q["state"].encode(), want_state.encode()):
                return Verdict("bad", None, "wrong_state", keys)
            return Verdict("ok", q["code"], "ok", keys)
        if not stateless_ok:
            return Verdict("bad", None, "no_state", keys)
        return Verdict("ok", q["code"], "ok_stateless", keys)
    try:
        target = URL("https://" + ACCOUNTS[1] + "/").join(URL(loc))
        pairs = parse_qsl(target.query_string, keep_blank_values=True)
        scheme = (target.scheme or "").lower()
    except (ValueError, TypeError, UnicodeDecodeError):
        return Verdict("bad", None, "unparsable")
    names = [k for k, _ in pairs]
    if scheme == REDIRECT_SCHEME:
        return Verdict("bad", None, "address", log_keys(names))   # our scheme, not our exact address
    if "code" in names or "error" in names:
        return Verdict("bad", None, "foreign", log_keys(names))
    return Verdict("none", None, "hop")


def callback(location, want_state, stateless_ok=False):
    """(verdict, code): see ``classify``."""
    v = classify(location, want_state, stateless_ok)
    return v.verdict, v.code


class Refused(Exception):
    def __init__(self, reason, method, host, path, detail="", keys=()):
        super().__init__(f"refused {method} {host}{path}: {reason}")
        self.reason, self.method, self.host, self.path = reason, method, host, path
        self.detail, self.keys = detail, tuple(keys)   # for "callback": classify()'s fixed reason, key names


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
        self.g_auth_posts = 0       # password POSTs on this session (one per attempt)
        self.direct = None          # the one callback the guard passed on a direct reply: {seq, tag, location}

    # The requests whose own direct (unfollowed) reply may carry a state-less callback (b3 ruling 1).
    STATELESS_TAGS = ("C", "accept")

    def stateless_eligible(self, req, tag):
        """True only for the direct reply to this attempt's Verify or Accept POST that consumed its permit,
        or to this attempt's own (first) password POST: never a followed hop, never a locked attempt."""
        if self.locked or req.method != "POST" or authority(req.url) != ACCOUNTS:
            return False
        if tag in self.STATELESS_TAGS:
            return True
        return (tag is None and req.url.path == "/oauth2/g_authenticate" and not req.url.query_string
                and self.g_auth_posts == 1)

    def claim_direct(self, tag, location):
        """The connector's own C/accept handling: True (once) when the guard passed exactly this Location on
        the direct reply to exactly this request, with nothing sent since."""
        d, self.direct = self.direct, None
        return (d is not None and not self.locked and d["tag"] == tag and d["seq"] == self._seq
                and isinstance(location, str) and hmac.compare_digest(d["location"].encode(), location.encode()))

    def bound_code(self, code):
        """The library's redirect walk took ``code``: True only when it is the code of the callback the guard
        passed on the latest reply of this session (with nothing sent since), under that reply's own rule."""
        d = self.direct
        if d is None or self.locked or d["seq"] != self._seq or not isinstance(code, str) or not code:
            return False
        v = classify(d["location"], self.oauth_state, stateless_ok=d["stateless"])
        return v.verdict == "ok" and hmac.compare_digest(v.code.encode(), code.encode())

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
        if (permits is not None and req.method == "POST" and authority(req.url) == ACCOUNTS
                and req.url.path == "/oauth2/g_authenticate"):
            permits.g_auth_posts += 1
        if permits is not None:
            permits.direct = None
        resp = await handler(req)
        if (permits is not None and resp.status in (301, 302, 303, 307, 308)
                and authority(req.url) == ACCOUNTS):
            loc = resp.headers.get("Location", "")
            v = classify(loc, permits.oauth_state, stateless_ok=permits.stateless_eligible(req, tag))
            if v.verdict == "bad":
                # A code (or error) we can't tie to our own callback and state: nobody may take it, neither
                # the library's redirect walk nor the connector's C/accept handling.
                resp.release()
                permits.lock("callback")
                log.append(("refused", req.method, req.url.host, req.url.path, "callback", v.reason) + v.keys)
                raise Refused("callback", req.method, req.url.host, req.url.path, detail=v.reason, keys=v.keys)
            if v.verdict == "ok":
                permits.direct = {"seq": permits._seq, "tag": tag or ("g_authenticate" if req.method == "POST"
                                                                      else "hop"),
                                  "location": loc, "stateless": v.reason == "ok_stateless"}
                log.append(("callback", req.method, req.url.host, req.url.path, v.reason) + v.keys)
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
