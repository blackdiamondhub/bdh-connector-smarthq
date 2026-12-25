# Run in the hub container: (echo 'PHASE="<phase>"'; cat admit.py) | manage.py shell
# Phases: creds, found, listen, admit, egress, audit. Prints one "GATE <phase> {json}" line per phase.
# The sign-in values are the connector test fake's fixed ones (smarthq/tests/fakege.py), not an account;
# they are still never printed.
import json
from html.parser import HTMLParser

from django.contrib.auth.models import User
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from appliances import connector_ops, registry
from appliances.models import Appliance, ApplianceProposal, CurrentValue
from broker.models import AppInstall, AuditEntry

APP = "smarthq"
FAKE_EMAIL, FAKE_PASSWORD = "stefan.real@example.com", "hunter2-Pw"
BUSY = "D828C9000001"  # the M0b capture's running machine ("Home Washer Dryer")


def client():
    u, _ = User.objects.get_or_create(username="gate-admin", defaults={"is_staff": True, "is_superuser": True})
    c = Client(HTTP_HOST="localhost")
    c.force_login(u)
    return c


class _Form(HTMLParser):
    """The page's current form values: Settings saves the whole page, so a POST must carry every field."""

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


def page_form(c, url):
    f = _Form()
    f.feed(c.get(url).content.decode())
    f.d.pop("csrfmiddlewaretoken", None)
    return f.d


def out(d):
    print("GATE", PHASE, json.dumps(d, default=str, sort_keys=True))  # noqa: F821 - PHASE is prepended


install = AppInstall.objects.filter(app_id=APP).first()
props = [p for p in connector_ops.found() if p.app_id == APP]

if PHASE == "creds":  # noqa: F821
    c, url = client(), reverse("hub_settings_app", args=[APP])
    form = page_form(c, url)
    form.update(email=[FAKE_EMAIL], password=[FAKE_PASSWORD])
    r = c.post(url, form)
    out({"status": r.status_code, "saved": "saved=1" in r.get("Location", "")})

elif PHASE == "found":  # noqa: F821
    out({"proposals": sorted((p.name, p.type, p.local_id[-4:] if p.local_id else "") for p in props),
         "appliances": Appliance.objects.filter(source_app=APP).count()})

elif PHASE == "listen":  # noqa: F821
    want = [p for p in props if p.name == "Home Washer Dryer"]
    if len(want) != 1:
        out({"ok": False, "why": f"{len(want)} matching proposals", "names": [p.name for p in props]})
    else:
        p = want[0]
        r = client().post(reverse("hub_settings_app_machines", args=[APP]),
                          {"row": f"p{p.pk}", "on": "1", "stamp": connector_ops.connect_stamp(p, install)})
        try:
            outcome = r.json().get("outcome")
        except ValueError:
            outcome = f"http {r.status_code}"
        a = Appliance.objects.filter(source_app=APP, local_id=p.local_id).first()
        out({"ok": outcome == "ok" and a is not None, "outcome": outcome, "appliance": a and a.key})

elif PHASE == "admit":  # noqa: F821
    res = {}
    apps = list(Appliance.objects.filter(source_app=APP))
    res["appliances"] = [(a.name, a.type) for a in apps]
    res["proposals_left"] = sorted(p.name for p in props)
    bound = next((a for a in apps if a.name == "Home Washer Dryer"), None)
    vals = {v.sensor: v.value for v in CurrentValue.objects.filter(appliance=bound)} if bound else {}
    res["bound_values"] = vals
    res["reports_accepted"] = bool(vals.get("online") is not None and vals.get("state"))
    try:
        registry.check_values({**{k: v for k, v in vals.items()}, "not_in_contract": 1}, bound)
        res["unknown_sensor"] = "ACCEPTED (fail)"
    except ValueError as exc:
        res["unknown_sensor"] = f"rejected: {str(exc)[:80]}"
    except Exception as exc:  # noqa: BLE001
        res["unknown_sensor"] = f"error {type(exc).__name__}"
    try:
        c = registry.get(bound)
        res["controls"] = sorted(getattr(c, "controls", {}) or {})
    except Exception as exc:  # noqa: BLE001
        res["controls"] = f"error {type(exc).__name__}: {exc}"[:120]
    manifest = (getattr(install, "manifest", None) or {}) if install else {}
    res["hooks"] = sorted(manifest.get("hooks") or [])
    res["execute_hook"] = "execute" in (manifest.get("hooks") or [])
    res["values_on_other_machines"] = CurrentValue.objects.filter(appliance__source_app=APP).exclude(
        appliance=bound).count() if bound else None
    res["pass"] = (len(apps) == 1 and len(props) == 2 and res["reports_accepted"]
                   and res["unknown_sensor"].startswith("rejected") and res["controls"] == []
                   and not res["execute_hook"] and res["values_on_other_machines"] == 0)
    out(res)

elif PHASE == "egress":  # noqa: F821
    from egress.models import EgressHost, GatewayReport

    rows = [(h.kind, h.host, h.sni, h.port, h.outcome, h.conns, h.mismatch)
            for h in EgressHost.objects.filter(app_id=APP).order_by("host", "kind")]
    allow = {"accounts.brillion.geappliances.com", "api.brillion.geappliances.com",
             "ws-us-west-2.brillion.geappliances.com"}
    out({"rows": rows, "reports": GatewayReport.objects.count(),
         "pass": bool(rows) and all(r[1] in allow and r[3] == 443 and r[4] == "ok" and not r[6] for r in rows)})

elif PHASE == "audit":  # noqa: F821
    since = timezone.now() - timezone.timedelta(hours=6)
    rows = list(AuditEntry.objects.filter(app_id=APP, created__gte=since).order_by("id")
                .values_list("created", "op", "allowed"))
    out({"entries": [(c.isoformat(timespec="seconds"), op, ok) for c, op, ok in rows]})
