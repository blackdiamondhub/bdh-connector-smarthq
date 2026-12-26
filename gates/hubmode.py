# Hub-mode stage phases (gates/hub_stage.sh), run in the hub container:
#   (echo 'PHASE="<phase>"'; echo 'ARG=<json>'; cat hubmode.py) | manage.py shell
# Prints one "GATE <phase> {json}" line. The account card is read and tapped through the hub's own views
# (Settings -> Apps -> smarthq), as a staff admin on the home network; the card's challenge is kept in a file
# in the hub container between phases and the admin's session cookie with it (a challenge is bound to the
# session that read it). Never prints a password, a code, a challenge or a session key.
import datetime as _dt
import json
import os
import re
import time

from django.conf import settings
from django.contrib.auth.models import User
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from appliances import connector_ops, rules
from appliances.models import Appliance, ApplianceProposal, Binding, CurrentValue
from bdh_sdk import appliances as ap
from broker.models import AppInstall, AuditEntry

APP = "smarthq"
EMAIL = "stefan.real@example.com"   # the fake's fixed test values (never printed)
PASSWORDS = {"X": "gate-pw-X1", "Y": "gate-pw-Y2", "Z": "gate-pw-Z3", "W": "gate-pw-W4", "main": "hunter2-Pw"}
CODES = {"good": "123456", "wrong": " 9 4 7 1 2 6\r\n", "bad_format": "12a456"}
WRONG_RE = re.compile(r"9\s*4\s*7\s*1\s*2\s*6")
STATE_DIR = "/tmp/gate-hubmode"
ARG = globals().get("ARG") or {}
os.makedirs(STATE_DIR, exist_ok=True)
install = AppInstall.objects.filter(app_id=APP).first()
SETTINGS_URL = reverse("hub_settings_app", args=[APP])
TAP_URL = reverse("hub_settings_app_account", args=[APP])
MACHINES_URL = reverse("hub_settings_app_machines", args=[APP])
LAN = dict(HTTP_HOST="localhost", REMOTE_ADDR="192.168.1.50")
VARIANTS = {"lan": {}, "public": {"REMOTE_ADDR": "8.8.8.8"}, "xff": {"HTTP_X_FORWARDED_FOR": "192.168.1.50"},
            "cf": {"HTTP_CF_CONNECTING_IP": "192.168.1.50"}}


def out(d):
    print("GATE", PHASE, json.dumps(d, default=str, sort_keys=True))  # noqa: F821 - PHASE is prepended


def admin():
    u, _ = User.objects.get_or_create(username="gate-admin", defaults={"is_staff": True, "is_superuser": True})
    return u


def client():
    """The admin's browser: one session for the whole stage, so a challenge read in one phase can be tapped
    in the next (as a page does)."""
    c = Client(**LAN)
    p = os.path.join(STATE_DIR, "session")
    if os.path.exists(p):
        c.cookies[settings.SESSION_COOKIE_NAME] = open(p).read().strip()
    else:
        c.force_login(admin())
        with open(p, "w") as f:
            f.write(c.cookies[settings.SESSION_COOKIE_NAME].value)
    return c


def card(c, slot):
    from hub_settings.account import _hash
    from hub_settings.models import AccountChallenge

    t0 = time.time()
    r = c.get(SETTINGS_URL + "?account=1")
    d = r.json() if r.status_code == 200 else {}
    m = re.search(r'data-challenge="([^"]*)"', d.get("html", ""))
    chal = m.group(1) if m else ""
    with open(os.path.join(STATE_DIR, f"chal-{slot}"), "w") as f:
        f.write(chal)
    row = AccountChallenge.objects.filter(challenge_hash=_hash(chal)).first() if chal else None
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", d.get("html", ""))).strip()
    return {"status": r.status_code, "state": d.get("state"), "challenge": bool(chal),
            "purpose": row and row.purpose, "stage": row and row.stage, "cred_rev": row and row.cred_rev,
            "text": text[:160], "t0": round(t0, 3), "t1": round(time.time(), 3)}


def wait_file(path, secs):
    end = time.time() + secs
    while time.time() < end:
        if os.path.exists(path):
            return True
        time.sleep(0.05)
    return False


def save(c, password, ready_file=None, go_file=None):
    """The real Settings POST. With ``go_file``: load the page first, write ``ready_file``, and POST only once
    ``go_file`` exists, so the harness can start the save at a chosen moment (a tap held at its dispatch).

    The commit is observed on the transaction side (review item 4): the view's vault write
    (``hub_settings.vault.set_secret``, the password) and every ``connection.commit()`` of this thread are timed,
    and the save's commit is the first one that starts after its vault write. ``commit_t0``/``commit_t1`` bound
    the moment the save became visible to other transactions; the response time ``t1`` is not used for that."""
    from django.db import connection

    from hub_settings import vault as _vault

    form = page_form(c, SETTINGS_URL)
    form.update(email=[EMAIL], password=[PASSWORDS[password]])
    went = None
    if go_file:
        with open(ready_file, "w") as f:
            f.write(str(time.time()))
        went = wait_file(go_file, 120)
    sets, commits = [], []
    real_set, real_commit = _vault.set_secret, connection.commit

    def set_wrap(*a, **kw):
        sets.append(time.time())
        return real_set(*a, **kw)

    def commit_wrap():
        t = time.time()
        real_commit()
        commits.append((t, time.time()))
    _vault.set_secret, connection.commit = set_wrap, commit_wrap
    try:
        t0 = time.time()
        r = c.post(SETTINGS_URL, form)
        t1 = time.time()
    finally:
        _vault.set_secret, connection.commit = real_set, real_commit
    mine = [x for x in commits if sets and x[0] >= sets[-1]]
    return {"status": r.status_code, "saved": "saved=1" in r.get("Location", ""), "t0": round(t0, 3),
            "t1": round(t1, 3), "go": went, "vault_set_at": round(sets[-1], 3) if sets else None,
            "commit_t0": round(mine[0][0], 3) if mine else None, "commit_t1": round(mine[0][1], 3) if mine else None,
            "commits": len(commits)}


def setting(c, key, values):
    """A Settings POST that changes one ordinary setting (email kept, password left blank: no credential
    change)."""
    form = page_form(c, SETTINGS_URL)
    form[key] = list(values)
    form["email"] = [EMAIL]
    form["password"] = [""]
    r = c.post(SETTINGS_URL, form)
    return {"status": r.status_code, "saved": "saved=1" in r.get("Location", ""), "key": key, "values": values}


def page_form(c, url):
    from html.parser import HTMLParser

    class F(HTMLParser):
        def __init__(self):
            super().__init__()
            self.d, self.sel, self.first, self.ta = {}, None, None, None

        def handle_starttag(self, tag, a):
            a = dict(a)
            n = a.get("name")
            if tag == "input" and n:
                kind = a.get("type", "text")
                if kind in ("checkbox", "radio"):
                    if "checked" in a:
                        self.d.setdefault(n, []).append(a.get("value", "on"))
                elif kind not in ("submit", "button"):
                    self.d.setdefault(n, []).append(a.get("value", ""))
            elif tag == "select" and n:
                self.sel, self.first = n, None
                self.d.setdefault(n, [])
            elif tag == "option" and self.sel:
                if self.first is None:
                    self.first = a.get("value", "")
                if "selected" in a:
                    self.d[self.sel].append(a.get("value", ""))
            elif tag == "textarea" and n:
                self.ta = n
                self.d[n] = [""]

        def handle_endtag(self, tag):
            if tag == "select" and self.sel:
                if not self.d[self.sel] and self.first is not None:
                    self.d[self.sel].append(self.first)
                self.sel = None
            elif tag == "textarea":
                self.ta = None

        def handle_data(self, data):
            if self.ta:
                self.d[self.ta][0] += data

    f = F()
    f.feed(c.get(url).content.decode())
    f.d.pop("csrfmiddlewaretoken", None)
    return f.d


def tap(c, slot, action, code=None, variant="lan", hold_file=None, ready_file=None, go_file=None):
    """A tap through the hub's own view. With ``hold_file``: the moment the view reaches its dispatch (the
    install row locked, the signed call to the app about to go) is written there, so the harness knows the
    tap is held there (the app is paused, so the call waits in flight) before it starts the save. With
    ``go_file``: the shell is up and the challenge read (``ready_file`` written), and the POST waits for it."""
    chal = open(os.path.join(STATE_DIR, f"chal-{slot}")).read().strip()
    body = {"action": action, "challenge": chal}
    if code is not None:
        body["code"] = CODES[code]
    if hold_file:
        from broker import remote as _remote  # hub_settings.account imports it inside the view

        real = _remote.signed_request

        def marked(*a, **kw):
            with open(hold_file, "w") as f:
                f.write(str(round(time.time(), 3)))
            return real(*a, **kw)
        _remote.signed_request = marked
    if go_file:
        with open(ready_file, "w") as f:
            f.write(str(time.time()))
        wait_file(go_file, 120)
    t0 = time.time()
    r = c.post(TAP_URL, body, **VARIANTS[variant])
    t1 = time.time()
    raw = r.content.decode(errors="replace")
    d = r.json() if r.status_code == 200 else {}
    from hub_settings.account import _hash
    from hub_settings.models import AccountChallenge

    row = AccountChallenge.objects.filter(challenge_hash=_hash(chal)).first() if chal else None
    return {"status": r.status_code, "outcome": d.get("outcome"), "state": d.get("state"),
            "consumed": bool(row and row.consumed_at), "t0": round(t0, 3), "t1": round(t1, 3),
            "secs": round(t1 - t0, 2), "reply_has_wrong_code": bool(WRONG_RE.search(raw)),
            "reply_has_good_code": CODES["good"] in raw}


def bound():
    return {a.name: a for a in Appliance.objects.filter(source_app=APP)
            if Binding.objects.filter(appliance=a, until__isnull=True).exists()}


def fresh_row(a, now):
    vals = list(CurrentValue.objects.filter(appliance=a))
    newest = max((v.observed_at for v in vals), default=None)
    conds = rules.conditions(a, now)[0]
    v = {x.sensor: x.value for x in vals}
    return {"key": a.key, "newest": newest and round(newest.timestamp(), 1),
            "age": newest and round((now - newest).total_seconds()), "stale": ap.STALE in conds,
            "online": v.get("online"), "state": v.get("state")}


c = None
if PHASE == "card":  # noqa: F821
    out(card(client(), ARG.get("slot", "a")))

elif PHASE == "tap":  # noqa: F821
    out(tap(client(), ARG.get("slot", "a"), ARG["action"], ARG.get("code"), ARG.get("variant", "lan"),
            ARG.get("hold_file"), ARG.get("ready_file"), ARG.get("go_file")))

elif PHASE == "save":  # noqa: F821
    out(save(client(), ARG["password"], ARG.get("ready_file"), ARG.get("go_file")))

elif PHASE == "setting":  # noqa: F821
    out(setting(client(), ARG["key"], ARG["values"]))

elif PHASE == "listen":  # noqa: F821 - Listen On for the named proposals, through the Machines card
    c = client()
    res = {}
    for name in ARG["names"]:
        p = next((p for p in connector_ops.found() if p.app_id == APP and p.name == name), None)
        if p is None:
            res[name] = "no proposal"
            continue
        r = c.post(MACHINES_URL, {"row": f"p{p.pk}", "on": "1", "stamp": connector_ops.connect_stamp(p, install)})
        res[name] = r.json().get("outcome") if r.status_code == 200 else f"http {r.status_code}"
    out({"outcomes": res, "bound": sorted(bound())})

elif PHASE == "off_direct":  # noqa: F821 - Listen Off while the app is paused (the hub's own function)
    a = bound()[ARG["name"]]
    b = Binding.objects.get(appliance=a, until__isnull=True)
    connector_ops.listen_off(install.pk, a.pk, b.pk, admin())
    out({"off": a.key, "gen": b.pk, "local_id": a.local_id})

elif PHASE == "on_direct":  # noqa: F821 - Listen On while the app is paused: the account check from the
    # last list the hub read before the pause (ARG serials), as listen_check would build it
    from hub_settings.account import install_cred_rev

    p = next(p for p in connector_ops.found() if p.app_id == APP and p.name == ARG["name"])
    connector_ops.connect(p.pk, admin(), stamp=connector_ops.connect_stamp(p, install),
                          account_check=(p.local_id, tuple(ARG["serials"]), install_cred_rev(install)),
                          audit="gate on_direct")
    a = Appliance.objects.get(source_app=APP, local_id=p.local_id)
    out({"on": a.key, "gen": Binding.objects.get(appliance=a, until__isnull=True).pk})

elif PHASE == "serials":  # noqa: F821
    out({"serials": sorted(filter(None, [p.local_id for p in connector_ops.found() if p.app_id == APP]
                                  + [a.local_id for a in bound().values()]))})

elif PHASE == "fresh":  # noqa: F821
    now = timezone.now()
    out({"at": round(now.timestamp(), 1), "rows": {n: fresh_row(a, now) for n, a in sorted(bound().items())}})

elif PHASE == "sample":  # noqa: F821 - the report sampler: every 5 s, each bound machine's newest reading
    from django.db import close_old_connections

    last = {}
    end = time.time() + float(ARG.get("secs", 3600))
    while time.time() < end:
        close_old_connections()
        now = timezone.now()
        for n, a in sorted(bound().items()):
            r = fresh_row(a, now)
            sig = (r["newest"], r["stale"], r["online"], r["state"])
            if last.get(n) != sig:
                last[n] = sig
                print("SAMPLE", json.dumps({"t": round(now.timestamp(), 1), "name": n, **r}), flush=True)
        time.sleep(5)

elif PHASE == "unbound":  # noqa: F821 - G-admit: an unbound machine's event reaches nothing in the hub
    names = ARG["names"]
    rows = {}
    for n in names:
        a = Appliance.objects.filter(source_app=APP, name=n).first()
        rows[n] = {"appliance": a is not None,
                   "values": CurrentValue.objects.filter(appliance=a).count() if a else 0,
                   "proposal": ApplianceProposal.objects.filter(app_id=APP, name=n).exists()}
    since = _dt.datetime.fromtimestamp(float(ARG["since"]), tz=_dt.timezone.utc)
    ops = list(AuditEntry.objects.filter(app_id=APP, created__gte=since).values_list("op", "allowed"))
    out({"rows": rows, "ops_since": ops,
         "pass": all(not r["appliance"] and not r["values"] and r["proposal"] for r in rows.values())
         and not any(op in ("alerts.push", "notify.phone", "speakers.announce") for op, _ in ops)})

elif PHASE == "ops":  # noqa: F821 - audit ops since an epoch (pushes, pop-ups, taps)
    since = _dt.datetime.fromtimestamp(float(ARG["since"]), tz=_dt.timezone.utc)
    until = _dt.datetime.fromtimestamp(float(ARG.get("until", time.time() + 1)), tz=_dt.timezone.utc)
    rows = list(AuditEntry.objects.filter(app_id=APP, created__gte=since, created__lt=until).order_by("id"))
    counts = {}
    for e in rows:
        k = f"{e.op}:{'ok' if e.allowed else 'denied'}"
        counts[k] = counts.get(k, 0) + 1
    taps, bad = [], []
    for e in rows:
        if not e.op.startswith("account."):
            continue
        try:
            d = json.loads(e.detail or "{}")
        except ValueError:
            d = {}
        taps.append((e.op, d.get("outcome")))
        if not d.get("uid") or "challenge" in d or "code" in d or WRONG_RE.search(e.detail or "") \
                or CODES["good"] in (e.detail or ""):
            bad.append(e.op)
    out({"counts": counts, "taps": taps, "tap_audit_bad": bad,
         "pushes": [(round(e.created.timestamp(), 1), e.op) for e in rows if e.op in ("notify.phone", "alerts.push")]})

elif PHASE == "sensor_absent":  # noqa: F821 - G-admit: the undeclared sensor was not stored
    out({"stored": CurrentValue.objects.filter(appliance__source_app=APP, sensor="not_in_contract").count(),
         "bound_values": {v.sensor: v.value for v in CurrentValue.objects.filter(
             appliance__source_app=APP, appliance__name="Home Washer Dryer")}})

elif PHASE == "secret_rev":  # noqa: F821 - the app's versioned vault records: name, rev, last write (no values)
    from hub_settings.models import AppSecret

    out({"records": [[s.name, s.rev, round(s.updated.timestamp(), 3)]
                     for s in AppSecret.objects.filter(app_id=APP, rev__isnull=False).order_by("name")]})

elif PHASE == "lockwatch":  # noqa: F821 - L1: every session waiting on a lock while touching broker_appinstall
    # (the broker's install-row SELECT ... FOR UPDATE), polled every 50 ms: first and last seen per pid; and
    # whether an idle-in-transaction session held a row lock on broker_appinstall meanwhile (the tap).
    from django.db import connection

    end = time.time() + float(ARG.get("secs", 30))
    waits, holder_seen = {}, []
    if ARG.get("ready_file"):
        with open(ARG["ready_file"], "w") as f:
            f.write(str(time.time()))
    with connection.cursor() as cur:
        while time.time() < end:
            cur.execute("select pid, left(query, 60) from pg_stat_activity where wait_event_type = 'Lock' "
                        "and query ilike '%%broker_appinstall%%' and pid <> pg_backend_pid()")
            t = time.time()
            for pid, q in cur.fetchall():
                w = waits.setdefault(str(pid), {"first": round(t, 3), "query": q})
                w["last"] = round(t, 3)
            cur.execute("select count(*) from pg_locks l join pg_stat_activity a using (pid) where l.relation = "
                        "'broker_appinstall'::regclass and l.mode = 'RowShareLock' and a.state = 'idle in transaction'")
            if cur.fetchone()[0] and waits and any(t - w["last"] < 0.06 for w in waits.values()):
                holder_seen.append(round(t, 3))
            time.sleep(0.05)
    out({"waits": waits, "holder_seen_during_wait": len(holder_seen),
         "holder_first": holder_seen[0] if holder_seen else None})

elif PHASE == "ntfy_setup":  # noqa: F821 - point the stack hub's phone pushes at the fake's sink (test values)
    from hub_settings import phone, store, vault
    from hub_settings.models import AppSetting

    AppSetting.objects.update_or_create(app_id="hub", key=phone.SERVER_KEY, defaults={"value": ARG["server"]})
    vault.set_secret(phone.VAULT_OWNER, phone.TOPIC_KEY, "bdh-gate-topic")
    store.clear()
    out({"server": phone.server(), "topic_saved": phone.topic_saved()})

else:
    out({"error": "unknown phase"})
