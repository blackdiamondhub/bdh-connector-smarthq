"""GE sign-in page checks (plan v16.3 §1.7.2, §1.8.1; ported from the M0 probe's chooser.py).

Nothing here stores raw page text. Destination text goes through mask(); attribute values that are
not short method words are reduced to a class (length and character set), never stored.
"""
import re

from bs4 import BeautifulSoup
from yarl import URL

ACCOUNTS = "accounts.brillion.geappliances.com"
KNOWN_KINDS = {"email", "sms", "text", "voice", "phone", "call"}
REMEMBER = re.compile(r"remember|trust|device", re.I)
BENIGN_ATTRS = {"name", "value", "type", "class", "id", "style", "role", "tabindex", "form",
                "aria-label", "aria-describedby", "title", "disabled"}


def mask(s):
    """Mask destinations in visible text: emails -> first char + '•••@…'; long digit runs -> '•••' +
    last 4. Text that GE already masked keeps its last 4 digits only."""
    if not isinstance(s, str):
        return s
    s = re.sub(r"[\w.+*•-]+@[\w.*•-]+", lambda m: (m.group(0)[0] if m.group(0)[0] not in "*•" else "") + "•••@…", s)

    def digits(m):
        d = re.sub(r"\D", "", m.group(0))
        return "•••" + d[-4:] if len(d) >= 5 else m.group(0)

    s = re.sub(r"\+?[\d][\d ().*•-]{3,}\d", digits, s)
    return s


def value_class(v):
    if v is None:
        return None
    v = str(v)
    if re.fullmatch(r"[a-z_]{1,16}", v):
        return "word:" + v
    if v == "":
        return "empty"
    cs = "hex" if re.fullmatch(r"[0-9a-fA-F]+", v) else "alnum" if v.isalnum() else "other"
    return f"opaque(len={len(v)},{cs})"


def action_raw(a):
    """Class of a form's action attribute as written, so a record can tell them apart."""
    if a is None:
        return "absent"
    a = a.strip()
    if a == "":
        return "empty"
    if a in ("#", "?") or a.startswith("#"):
        return "self:" + a[0]
    u = URL(a)
    if u.host:
        return "absolute"
    return "rooted" if a.startswith("/") else "relative"


def resolve_action(a, page_url):
    """Where the browser would submit the form (HTML: absent or empty action -> the document URL).
    Fragments are dropped."""
    page = URL(page_url).with_fragment(None)
    if a is None or a.strip() == "":
        return page
    return page.join(URL(a.strip())).with_fragment(None)


def _action(a, base_path):
    u = URL(a or "")
    path = u.path if u.path else base_path
    return {"path": path, "query": sorted(u.query.keys()), "absolute_host": u.host, "raw": action_raw(a)}


def _autosubmit(soup):
    scripts = soup.find_all("script")
    inline = [s.get_text() or "" for s in scripts if not s.get("src")]
    return {
        "script_count": len(scripts),
        "script_srcs": sorted({(URL(s["src"]).host or "") + URL(s["src"]).path for s in scripts
                               if s.get("src")}),
        "inline_count": len(inline),
        "inline_submit_or_fetch": any(re.search(r"\.submit\s*\(|fetch\s*\(|XMLHttpRequest|\$\.(post|ajax)", x)
                                      for x in inline),
        "meta_refresh": bool(soup.find("meta", attrs={"http-equiv": re.compile("refresh", re.I)})),
        "body_onload": bool(soup.body and soup.body.get("onload")),
        "autofocus_submit": bool(soup.find(["button", "input"], attrs={"autofocus": True, "type": "submit"})),
    }


def shape(html, page_path):
    """Redaction-safe description of a page."""
    soup = BeautifulSoup(html, "html.parser")
    forms = []
    for f in soup.find_all("form"):
        inputs = [{"name": i.get("name"), "type": (i.get("type") or "text").lower(),
                   "value": "[csrf]" if i.get("name") == "_csrf" else value_class(i.get("value"))}
                  for i in f.find_all("input")]
        buttons = []
        for b in f.find_all("button"):
            buttons.append({"name": b.get("name"), "type": b.get("type"),
                            "value": value_class(b.get("value")),
                            "attrs": sorted(b.attrs.keys()),
                            "text": mask(" ".join(b.get_text(" ").split()))[:120]})
        texts = [mask(" ".join(x.split()))[:120] for x in f.stripped_strings][:40]
        forms.append({"id": f.get("id"), "method": (f.get("method") or "get").lower(),
                      "action": _action(f.get("action"), page_path), "inputs": inputs,
                      "buttons": buttons, "text": texts})
    remember = sorted({i.get("name") or "" for i in soup.find_all("input")
                       if REMEMBER.search((i.get("name") or "") + " " + (i.get("id") or ""))})
    return {"title": mask(soup.title.get_text().strip()) if soup.title else None,
            "forms": forms, "autosubmit": _autosubmit(soup), "script_targets": script_targets(soup),
            "remember_device_fields": remember,
            "csrf_present": bool(soup.find("input", attrs={"name": "_csrf"})),
            "markers": [m for m in ("verifyOptionForm", "addMfaForm", "/oauth2/terms/accept",
                                    "alert_pane", "authorized", "locked", "too many")
                        if m.lower() in html.lower()]}


def validate_chooser(html):
    """Return (methods, problems). methods: [{id, kind, label, stable_id}] with label masked."""
    soup = BeautifulSoup(html, "html.parser")
    problems = []
    form = soup.find("form", id="verifyOptionForm")
    if form is None:
        return [], ["no verifyOptionForm"]
    a = _autosubmit(soup)
    if a["inline_submit_or_fetch"] or a["meta_refresh"] or a["body_onload"] or a["autofocus_submit"]:
        problems.append("autosubmit or script")
    if not form.find("input", attrs={"name": "_csrf"}):
        problems.append("no _csrf in form")
    methods = []
    for b in form.find_all("button"):
        name, val = b.get("name") or "", b.get("value") or ""
        if not name.endswith("_btn") or not val:
            continue
        kind = val if val in KNOWN_KINDS else None
        if kind is None:
            problems.append("unknown method value")
            continue
        extra = sorted(k for k in b.attrs if k not in BENIGN_ATTRS)
        methods.append({"id": val, "kind": kind,
                        "label": mask(" ".join(b.get_text(" ").split()))[:60],
                        "stable_id": "present:" + ",".join(extra) if extra else "absent"})
    hidden = sorted(i.get("name") or "" for i in form.find_all("input", attrs={"type": "hidden"})
                    if i.get("name") not in ("_csrf",))
    if not methods:
        problems.append("no methods")
    return methods, problems + ([f"extra hidden inputs: {hidden}"] if hidden else [])


OPTIONS_PATH = "/account/active/security/verify/options"
SEND_B_PATH = "/account/active/security/verify/sendtotp/process"
VERIFY_PATH = "/account/active/security/verify/totpcode/process"
# What M0a′(a) saw at 15:18:11 PT (probe.md). Anything else is unexpected.
OBSERVED_SCRIPTS = {"/resources/scripts/common.js", "/resources/scripts/jquery-3.5.1.min.js",
                    "/resources/scripts/js/bootstrap-show-password.min.js",
                    "/resources/scripts/js/bootstrap.min.js"}
OBSERVED_BUTTON_ATTRS = {"class", "id", "name", "onclick", "type", "value"}


def _same_host(act):
    return act.host in (None, ACCOUNTS) and act.scheme in ("", "https")


def _same_target(u, path, query):
    """u is a resolved absolute URL."""
    return (u.scheme == "https" and u.host == ACCOUNTS and u.port == 443 and u.path == path
            and tuple(u.query.items()) == tuple(query))


def validate_observed(html, page_url="https://" + ACCOUNTS + OPTIONS_PATH):
    """Accept exactly the chooser shape M0a′(a) recorded (plan v13 §9.12).

    Returns (methods, csrf, problems). csrf is verifyOptionForm's _csrf (in memory only). This lets
    M0a′(b) offer a human-gated send; it is not proof that the GET has no side effects."""
    soup = BeautifulSoup(html, "html.parser")
    problems = []
    forms = soup.find_all("form")
    vf = soup.find("form", id="verifyOptionForm")
    if vf is None:
        return [], None, ["no verifyOptionForm"]
    act = resolve_action(vf.get("action"), page_url)
    if (vf.get("method") or "").lower() != "post":
        problems.append("verifyOptionForm method")
    if not _same_target(act, OPTIONS_PATH, ()):
        problems.append("verifyOptionForm action: " + action_raw(vf.get("action")))
    inputs = {}
    for i in vf.find_all("input"):
        if i.get("name") in inputs:
            problems.append("duplicate input")
        inputs[i.get("name")] = i
    if set(inputs) != {"mfaType", "_csrf"}:
        problems.append("verifyOptionForm inputs")
    elif (inputs["mfaType"].get("type") or "").lower() != "hidden" or (inputs["mfaType"].get("value") or "") != "":
        problems.append("mfaType not hidden and empty")
    csrf = inputs["_csrf"].get("value") if "_csrf" in inputs else None
    if not csrf:
        problems.append("no _csrf in form")
    for f in forms:
        if f is vf:
            continue
        names = sorted(i.get("name") or "" for i in f.find_all("input"))
        a2 = resolve_action(f.get("action"), page_url)
        if not (f.get("id") == "frmlogout" and names == ["_csrf", "signature"]
                and _same_target(a2, OPTIONS_PATH, ())):
            problems.append("unexpected form")
    a = _autosubmit(soup)
    if a["meta_refresh"] or a["body_onload"] or a["autofocus_submit"]:
        problems.append("autosubmit")
    if not set(a["script_srcs"]) <= OBSERVED_SCRIPTS or a["inline_count"] > 1:
        problems.append("scripts differ from M0a′(a)")
    methods = []
    for b in vf.find_all("button"):
        name, val = b.get("name") or "", b.get("value") or ""
        if not name.endswith("_btn"):
            problems.append("unexpected button")
            continue
        if (b.get("type") or "").lower() != "button" or not set(b.attrs) <= OBSERVED_BUTTON_ATTRS:
            problems.append("button shape differs")
        if val not in KNOWN_KINDS:
            problems.append("unknown method value")
            continue
        text = " ".join(b.get_text(" ").split())
        methods.append({"id": val, "kind": "text" if val in ("sms", "text") else val,
                        "label_raw_is_kind": text.strip().lower() == val,
                        "label": mask(text)[:60], "stable_id": "absent"})
    if vf.find_all(["input"], attrs={"type": "submit"}):
        problems.append("submit input")
    if not methods:
        problems.append("no methods")
    return methods, csrf, problems


def _forms_found(soup, page_url):
    """Fixed, redaction-safe list of forms: id, method, where it posts and how the action was written."""
    out = []
    for f in soup.find_all("form"):
        u = resolve_action(f.get("action"), page_url)
        where = (u.path + ("?" + "&".join(sorted(u.query.keys())) if u.query else "")
                 if u.host == ACCOUNTS else "other host")
        out.append(f"{f.get('id') or '?'} {(f.get('method') or 'get').lower()} {where} "
                   f"(action {action_raw(f.get('action'))})")
    return ", ".join(out) or "no forms"


PATH_LIT = re.compile(r"""["'](/(?:account|oauth2)/[A-Za-z0-9_/\-]*)(\?[^"'\s]*)?["']""")


def script_targets(soup):
    """Account/OAuth path literals in inline scripts and on* attributes, redacted: path, query keys,
    and a query value only when it is a plain word. Record only; never used to send."""
    texts = [s.get_text() or "" for s in soup.find_all("script") if not s.get("src")]
    for el in soup.find_all(True):
        texts += [v for k, v in el.attrs.items() if k.lower().startswith("on") and isinstance(v, str)]
    found = set()
    for x in texts:
        for m in PATH_LIT.finditer(x):
            q = URL("x:" + (m.group(2) or "")).query if m.group(2) else {}
            qs = "&".join(f"{k}={v}" if re.fullmatch(r"[A-Za-z_]{1,32}", v) else f"{k}=?"
                          for k, v in sorted(q.items()))
            found.add(m.group(1) + ("?" + qs if qs else ""))
    calls = set()
    for x in texts:
        calls |= set(re.findall(r"\.(submit|attr\(\s*[\"']action|action\s*=|ajax|post|fetch)", x))
    handlers = set()
    for el in soup.find_all(True):
        for k, v in el.attrs.items():
            if k.lower().startswith("on") and isinstance(v, str):
                handlers |= {f"{k.lower()}:{n}" for n in re.findall(r"([A-Za-z_$][\w$.]{0,40})\s*\(", v)}
    return {"paths": sorted(found), "calls": sorted(c.replace(" ", "") for c in calls),
            "handlers": sorted(handlers)}


def _form_to(soup, path, query, page_url):
    for f in soup.find_all("form"):
        act = resolve_action(f.get("action"), page_url)
        if _same_target(act, path, query) and (f.get("method") or "").lower() == "post":
            return f
    return None


def _check_form(soup, f, allowed, required, method):
    first = soup.find("input", attrs={"name": "_csrf"})
    names = [i.get("name") or "" for i in f.find_all("input")]
    if len(names) != len(set(names)):
        return {"invalid": "duplicate input"}
    if not set(names) <= allowed or not required <= set(names):
        return {"invalid": "inputs " + ",".join(sorted(names))}
    c = f.find("input", attrs={"name": "_csrf"})
    if not c.get("value"):
        return {"invalid": "no _csrf"}
    if first is None or first.get("value") != c.get("value"):
        return {"invalid": "_csrf mismatch"}
    m = f.find("input", attrs={"name": "mfaType"})
    if m is not None and (m.get("value") or "") not in ("", method):
        return {"invalid": "mfaType value"}
    return {"id": f.get("id"), "csrf": c.get("value"), "inputs": sorted(names)}


def interstitial_form(html, method="email", page_url="https://" + ACCOUNTS + "/account/active/security/verify/sendtotp"):
    """A's reply must carry a POST form to the exact B target, inputs within {mfaType, _csrf}, and
    a _csrf equal to the page's first one (R9-4, §9.12)."""
    soup = BeautifulSoup(html, "html.parser")
    f = _form_to(soup, SEND_B_PATH, (("emailType", "MFA_VERIFICATION"),), page_url)
    if f is None:
        return {"invalid": "no form posts to " + SEND_B_PATH + "?emailType=MFA_VERIFICATION; found "
                + _forms_found(soup, page_url)}
    return _check_form(soup, f, {"mfaType", "_csrf"}, {"_csrf"}, method)


# Lead ruling (2026-12-21, B only; the code-page rule below is unchanged): GE's real A reply has no form
# posting to B; its SEND EMAIL handler could not be traced. B may still be sent when A's reply is GE's
# "send code" page as recorded: served at A's URL, exactly one form carrying mfaType (POST, inputs exactly
# mfaType=<method> and _csrf, the page's own _csrf), and the page's script names exactly one /account/
# address, which is the B target. gehomesdk sends the same B for every GE Home user.
B_LITERAL = SEND_B_PATH + "?emailType=MFA_VERIFICATION"


def interstitial_by_ruling(html, method="email", page_url="https://" + ACCOUNTS + "/account/active/security/verify/sendtotp"):
    u = URL(page_url)
    if (u.scheme, u.host, u.port, u.path, u.query_string) != ("https", ACCOUNTS, 443,
                                                              "/account/active/security/verify/sendtotp", ""):
        return {"invalid": "ruling: page is not A's URL"}
    soup = BeautifulSoup(html, "html.parser")
    forms = [f for f in soup.find_all("form") if f.find("input", attrs={"name": "mfaType"})]
    if len(forms) != 1:
        return {"invalid": f"ruling: {len(forms)} forms carry mfaType, expected 1"}
    f = forms[0]
    if (f.get("method") or "").lower() != "post":
        return {"invalid": "ruling: mfaType form is not POST"}
    m = f.find("input", attrs={"name": "mfaType"})
    if (m.get("value") or "") != method:
        return {"invalid": "ruling: mfaType value"}
    r = _check_form(soup, f, {"mfaType", "_csrf"}, {"mfaType", "_csrf"}, method)
    if r.get("invalid"):
        return {"invalid": "ruling: " + r["invalid"]}
    sends = [p for p in script_targets(soup)["paths"] if p.startswith("/account/")]
    if sends != [B_LITERAL]:
        return {"invalid": "ruling: script /account/ addresses " + (", ".join(sends) or "none")
                + "; need exactly " + B_LITERAL}
    r["path"] = "lead ruling: B literal"
    return r


# Code page (reviewer ruling 2026-12-15, lead ruling 2026-12-21): Verify needs EITHER an explicit POST action to
# the exact target, OR (lead ruling) the implied target gehomesdk posts to: a form with no action whose page
# script names exactly VERIFY_PATH (code_form_by_ruling). M0a'(b) confirmed this shape live on 2026-12-21.
CODE_FIELDS = {"mfaType", "totpCode", "_csrf"}


def code_form(html, method="email", page_url="https://" + ACCOUNTS + SEND_B_PATH + "?emailType=MFA_VERIFICATION"):
    """B's (or a wrong-code C's) reply must carry the code-entry form; see the rule above."""
    soup = BeautifulSoup(html, "html.parser")
    f = None
    for cand in soup.find_all("form"):
        if cand.get("action") is not None and cand.get("action").strip() != "" \
                and (cand.get("method") or "").lower() == "post" \
                and _same_target(resolve_action(cand.get("action"), page_url), VERIFY_PATH, ()):
            f = cand
            break
    if f is not None:
        names = sorted(i.get("name") or "" for i in f.find_all("input"))
        if set(names) != CODE_FIELDS or len(names) != len(CODE_FIELDS):
            return {"invalid": "code form fields " + ",".join(names) + " (need exactly mfaType,totpCode,_csrf)"}
        r = _check_form(soup, f, CODE_FIELDS, CODE_FIELDS, method)
        if not r.get("invalid"):
            r["path"] = "explicit action"
        return r
    return code_form_by_ruling(soup, method)

def code_form_by_ruling(soup, method):
    """Lead ruling 2026-12-21 (gehomesdk posts Verify to VERIFY_PATH with mfaType, totpCode, _csrf):
    exactly one form holds totpCode; it is POST; its inputs are exactly those three with the page's own
    _csrf and mfaType=<method>; its action is absent/empty (target implied) and the page's script names
    VERIFY_PATH exactly, with no other totpcode address."""
    boxes = soup.find_all("input", attrs={"name": "totpCode"})
    if len(boxes) != 1 or boxes[0].find_parent("form") is None:
        return {"invalid": f"ruling: {len(boxes)} totpCode inputs; found " + _forms_found(soup, "https://" + ACCOUNTS + "/")}
    f = boxes[0].find_parent("form")
    if (f.get("method") or "").lower() != "post":
        return {"invalid": "ruling: code form is not POST"}
    if (f.get("action") or "").strip() not in ("", "#"):
        return {"invalid": "ruling: code form has an action elsewhere (" + action_raw(f.get("action")) + ")"}
    names = sorted(i.get("name") or "" for i in f.find_all("input"))
    if set(names) != CODE_FIELDS or len(names) != len(CODE_FIELDS):
        return {"invalid": "ruling: code form fields " + ",".join(names) + " (need exactly mfaType,totpCode,_csrf)"}
    m = f.find("input", attrs={"name": "mfaType"})
    if (m.get("value") or "") not in ("", method):
        return {"invalid": "ruling: mfaType value"}
    r = _check_form(soup, f, CODE_FIELDS, CODE_FIELDS, method)
    if r.get("invalid"):
        return {"invalid": "ruling: " + r["invalid"]}
    paths = script_targets(soup)["paths"]
    codes = [p for p in paths if "totpcode" in p.lower()]
    if codes != [VERIFY_PATH]:
        return {"invalid": "ruling: script totpcode addresses " + (", ".join(codes) or "none")
                + "; need exactly " + VERIFY_PATH}
    r["path"] = "lead ruling: implied verify target"
    return r


LOCK_WORDS = re.compile(r"\blocked\b|too many|temporarily (disabled|blocked)|try again later", re.I)


def locked_page(html):
    soup = BeautifulSoup(html, "html.parser")
    for s in soup(["script", "style"]):
        s.decompose()
    return bool(LOCK_WORDS.search(soup.get_text(" ")))


def interstitial(html, method="email", page_url="https://" + ACCOUNTS + "/account/active/security/verify/sendtotp"):
    """A's reply: a form posting to B, else GE's recorded send page under the lead's B ruling."""
    strict = interstitial_form(html, method, page_url)
    if not strict.get("invalid"):
        return strict
    r = interstitial_by_ruling(html, method, page_url)
    if r.get("invalid"):
        r["invalid"] = strict["invalid"] + "; " + r["invalid"]
    return r


# GE's expiry marker on a re-rendered code page was never captured (M0a'); until it is, a re-render reads as
# wrong_code (plan §1.8.1 step 4). Kept as a function so the marker lands in one place.
EXPIRED_WORDS = None


def expired_page(html):
    if EXPIRED_WORDS is None:
        return False
    soup = BeautifulSoup(html, "html.parser")
    return bool(EXPIRED_WORDS.search(soup.get_text(" ")))


# Terms and consent forms (§1.7.2). GE's pages were not captured in M0a (GE showed neither), so the permitted
# hidden-field names follow the pinned gehomesdk handlers (it posts every input of the page's first form, or of
# frmsignin) and the login form M0 recorded (_csrf, signature). Any other name, a visible input we don't know,
# another action or method: not a challenge (state refused).
TERMS_HIDDEN = frozenset({"_csrf", "signature"})
TERMS_SET = {"developerTerms": "on", "connected_terms": "on"}
CONSENT_HIDDEN = frozenset({"_csrf", "signature", "authorized"})
CONSENT_SET = {"authorized": "yes"}
TERMS_PATH = "/oauth2/terms/accept"
CONSENT_PATH = "/oauth2/code"
GE_TERMS_LINKS = ("https://www.geappliances.com/connected-home-smart-appliances/terms",)


def accept_form(html, page_url):
    """None when the page is neither a terms nor a consent page; else {kind, body} or {kind, invalid}."""
    if TERMS_PATH in html:
        kind, path, hidden, extra = "terms", TERMS_PATH, TERMS_HIDDEN, TERMS_SET
        soup = BeautifulSoup(html, "html.parser")
        f = soup.find("form")
    else:
        soup = BeautifulSoup(html, "html.parser")
        f = soup.find("form", id="frmsignin")
        if f is None or not f.find("input", attrs={"name": "authorized"}):
            return None
        kind, path, hidden, extra = "consent", CONSENT_PATH, CONSENT_HIDDEN, CONSENT_SET
    if f is None:
        return {"kind": kind, "invalid": "no form"}
    if (f.get("method") or "").lower() != "post":
        return {"kind": kind, "invalid": "method"}
    act = f.get("action")
    if act is not None and act.strip() and not _same_target(resolve_action(act, page_url), path, ()):
        return {"kind": kind, "invalid": "action " + action_raw(act)}
    if (act is None or not act.strip()) and not _same_target(resolve_action(act, page_url), path, ()):
        return {"kind": kind, "invalid": "implied action"}
    body = {}
    for i in f.find_all("input"):
        name = i.get("name") or ""
        typ = (i.get("type") or "text").lower()
        if not name:
            continue
        if name in body:
            return {"kind": kind, "invalid": "duplicate input"}
        if name in extra and typ in ("checkbox", "hidden"):
            body[name] = extra[name]
        elif name in hidden and typ == "hidden":
            body[name] = i.get("value") or ""
        else:
            return {"kind": kind, "invalid": "input " + (name if re.fullmatch(r"[A-Za-z_]{1,32}", name) else "?")}
    for name, value in extra.items():
        if kind == "consent" or name in body:
            body[name] = value
    if kind == "terms" and not set(extra) <= set(body):
        body.update(extra)
    if not body.get("_csrf"):
        return {"kind": kind, "invalid": "no _csrf"}
    return {"kind": kind, "body": body}


def terms_link(html):
    """The terms link to show, only if it is one of GE's known addresses."""
    soup = BeautifulSoup(html, "html.parser")
    for a in soup.find_all("a", href=True):
        if a["href"] in GE_TERMS_LINKS:
            return a["href"]
    return ""