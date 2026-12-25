"""Hub-mode stage gates from $run/hub/steps.txt and samples_hub.txt (gates/hub_stage.sh). One line per row:
<row> PASS|FAIL <plan pass condition> :: <evidence>. A missing step is a FAIL, never a pass."""
import json
import pathlib
import sys

run = pathlib.Path(sys.argv[1])
H = run / "hub"
steps = {}
for line in (H / "steps.txt").read_text().splitlines() if (H / "steps.txt").exists() else ():
    label, _, raw = line.partition(" ")
    try:
        steps[label] = json.loads(raw)
    except ValueError:
        steps[label] = None
samples = []
for line in (H / "samples_hub.txt").read_text().splitlines() if (H / "samples_hub.txt").exists() else ():
    try:
        samples.append(json.loads(line.split(" ", 1)[1]))
    except (ValueError, IndexError):
        pass
lines = []


def row(name, cond, ok_fn, evidence_fn):
    try:
        ok = bool(ok_fn())
    except Exception as exc:  # noqa: BLE001 - a missing or malformed step is a FAIL
        ok, ev = False, f"missing evidence ({type(exc).__name__}: {exc})"[:200]
    else:
        try:
            ev = evidence_fn()
        except Exception as exc:  # noqa: BLE001
            ev = f"? ({type(exc).__name__})"
    lines.append(f"{name:<16} {'PASS' if ok else 'FAIL'}  {cond} :: {ev}")


def S(label):
    v = steps.get(label)
    if v is None:
        raise KeyError(label)
    return v


def ops(label, key):
    return S(label)["counts"].get(key, 0)


def notes(label, *what):
    return [e for e in S(label) if any(w in e["what"] for w in what)]


def series(name, t_from=0.0, t_to=1e12):
    return [s for s in samples if s["name"] == name and t_from <= s["t"] <= t_to]


def newest_after(name, t):
    return sorted({s["newest"] for s in samples if s["name"] == name and s["newest"] and s["newest"] > t})


# -- A. G-admit through the stack
row("admit-sensor", "§2/§5.3 G-admit: an undeclared sensor sent by the installed app through the real broker is "
    "rejected and not stored",
    lambda: "report returned False" in S("A.exec")["exec"] and any(" 400 " in x or "Bad Request" in x
                                                                   for x in S("A.exec")["hub_log"])
    and S("A.stored")["stored"] == 0,
    lambda: f"exec: {S('A.exec')['exec'].strip()[-80:]!r}; hub: {S('A.exec')['hub_log'][-2:]}; "
            f"stored {S('A.stored')['stored']}")
row("admit-unbound", "§2: an event on an unbound machine reaches the connector and leaves nothing: no appliance, no "
    "reading, no pop-up/push/speech",
    lambda: S("A.unbound")["pass"] and any("to=" in e["what"] and not e["what"].endswith("to=0")
                                           for e in notes("A.left_events", "set 02 0x2000")),
    lambda: f"{S('A.unbound')['rows']}; ops since {S('A.unbound')['ops_since']}; "
            f"fake {[e['what'] for e in notes('A.left_events', 'set 02')]}")

# -- B. freshness
marks = S("B.marks") if "B.marks" in steps else {}
cmarks = S("C.marks") if "C.marks" in steps else {}
t_change, t_sil, t_out = marks.get("change", 0), marks.get("silence", 0), cmarks.get("outage", 1e12)
# F3's silence ends at B.unsilence (before C); a run from before that step ends it at C's outage, which follows it
t_unsil = S("B.unsilence")["t"] if "B.unsilence" in steps else t_out


def end(name):
    return S("B.end")["rows"][name]


def gaps(name, t_to):
    ns = sorted({s["newest"] for s in series(name, 0, t_to) if s["newest"]})
    return [round(b - a) for a, b in zip(ns, ns[1:])]


row("fresh-asleep", "§3.3 asleep but reachable: fresh, the 5-min re-report continues (never STALE)",
    lambda: series("GateF1") and not any(s["stale"] for s in series("GateF1", 0, t_out))
    and max(gaps("GateF1", t_out)) <= 600 and len(gaps("GateF1", t_out)) >= 3 and not end("GateF1")["stale"],
    lambda: f"GateF1 report gaps {gaps('GateF1', t_out)} s; Home Washer Dryer gaps "
            f"{gaps('Home Washer Dryer', t_out)[-6:]} s; stale before the outage "
            f"{any(s['stale'] for s in series('GateF1', 0, t_out))}")
row("fresh-offline", "§3.3 list says offline: one report online=false, state=unknown, then none; STALE",
    lambda: len(newest_after("GateF2", t_change)) == 1 and end("GateF2")["stale"]
    and end("GateF2")["online"] is False and end("GateF2")["state"] == "unknown",
    lambda: f"reports after the change {len(newest_after('GateF2', t_change))}; end {end('GateF2')}")


def f3_silent():
    """§3.3 D6 condition 4: a running machine stays fresh until 10 min after its last ERD change or snapshot (the
    5-min re-report of that state may go on until then); then, with the snapshot it asks for unanswered (60 s),
    exactly one state=unknown report and nothing after it while the silence lasts."""
    newest = sorted({s["newest"] for s in series("GateF3", 0, t_unsil) if s["newest"]})
    before = [n for n in newest if n <= t_sil]
    after = [s for s in series("GateF3", t_sil, t_unsil) if s["newest"] and s["newest"] > t_sil]
    unknown = sorted({s["newest"] for s in after if s["state"] == "unknown"})
    first_unknown = unknown[0] if unknown else None
    running_after = sorted({s["newest"] for s in after if s["state"] == "running"})
    last_fresh = before[-1] if before else None
    return {"last_before": last_fresh, "unknown_at": [round(u - t_sil) for u in unknown],
            "running_reports_at": [round(r - t_sil) for r in running_after],
            "unknown_after_last_change": round(first_unknown - last_fresh) if unknown and last_fresh else None,
            "ok": bool(last_fresh) and len(unknown) == 1
            and all(r < first_unknown and r - last_fresh <= 600 for r in running_after)
            and not [s for s in after if s["newest"] > first_unknown]
            and 600 <= first_unknown - last_fresh <= 600 + 60 + 60}


row("fresh-silent", "§3.3 running but silent, no snapshot: re-reports only within 10 min of the last change, then "
    "one state=unknown report (after the 60 s snapshot wait), then none; STALE",
    lambda: f3_silent()["ok"] and end("GateF3")["stale"] and end("GateF3")["state"] == "unknown",
    lambda: f"{ {k: v for k, v in f3_silent().items() if k != 'ok'} } (s after the silence); end {end('GateF3')}")
row("fresh-removed", "§3.3 removed from the account: nothing; STALE",
    lambda: not [n for n in newest_after("GateF4", t_change + 15)] and end("GateF4")["stale"],
    lambda: f"reports after the removal {newest_after('GateF4', t_change + 15)}; end {end('GateF4')}")
def during_outage(name):  # reports stamped inside the outage (20 s grace for one in flight at its start)
    return [round(x - cmarks["outage"]) for x in newest_after(name, cmarks["outage"] + 20) if x < cmarks["back"]]


OUT_ROWS = ("GateF1", "Home Washer Dryer")
row("fresh-outage", "§3.3 vendor outage: nothing re-reported from memory; STALE; fresh again after",
    lambda: all(not during_outage(n) and S("C.end")["rows"][n]["stale"] for n in OUT_ROWS)
    and not S("C.recovered")["rows"]["GateF1"]["stale"],
    lambda: f"reports during the outage { {n: during_outage(n) for n in OUT_ROWS} }; STALE at the end "
            f"{ {n: S('C.end')['rows'][n]['stale'] for n in OUT_ROWS} }; F1 stale after "
            f"{S('C.recovered')['rows']['GateF1']['stale']}")
lines.append(f"{'fresh-hubrestart':<16} INFO  §3.3 ordinary hub restart: covered by the main stage's broker stop "
             "(G-finish, reports retried) and D2 below")

# -- D. crash/handoff
row("crash-before", "§4.4 connector crash before the commit: no pop-up",
    lambda: ops("D1.ops", "alerts.push:ok") == 0 and S("D1.killed")["state"] in ("exited", "dead"),
    lambda: f"{S('D1.killed')}; ops {S('D1.ops')['counts']}")
row("crash-after", "§4.4 crash after the commit, before the send (broker down: mine() None, held): one pop-up "
    "after restart",
    lambda: S("D2.committed")["read"] and S("D2.committed")["rows"] and ops("D2.ops", "alerts.push:ok") == 1
    and ops("D2.ops", "alerts.push:denied") == 0,
    lambda: f"committed {S('D2.committed')}; ops {S('D2.ops')['counts']}")
row("crash-disconnect", "§4.4 disconnect between the finish and the send: dropped",
    lambda: "off" in S("D3.off") and ops("D3.ops", "alerts.push:ok") == 0 and S("D3.relisten")["outcomes"],
    lambda: f"ops {S('D3.ops')['counts']}")
row("crash-rebind", "§4.4 disconnect -> connect (same key, new binding_gen) while held: dropped, nothing to the "
    "new binding",
    lambda: S("D4.on")["gen"] != S("D4.off")["gen"] and ops("D4.ops", "alerts.push:ok") == 0,
    lambda: f"gen {S('D4.off')['gen']} -> {S('D4.on')['gen']}; ops {S('D4.ops')['counts']}")
lines.append(f"{'crash-unit':<16} INFO  §4.4 rows proven in app mode only (D's packaged tests): hub accepts and "
             "connector crashes before recording (in_flight = shown), hub-restart duplicate, all spoken rows "
             "(no speakers in the stack), test-hook stalls inside secrets_set")


# -- E. Accept
def fake_terms(label):
    return notes(label, "POST /oauth2/terms/accept")


row("accept-entry", "§1.7.4 a sign-in that lands on GE's terms: needs_terms with an Accept challenge",
    lambda: S("E0.wipe")["running_during_wipe"] is False and S("E1.p1")["password_posts"] > S("E1.p1")["before"]
    and S("E1.terms.done")["ok"],
    lambda: f"wipe {S('E0.wipe')}; card {S('E1.terms.done')['last'].get('text', '')[:90]!r}")
row("accept-savefirst", "§1.7.4 save before the tap: stale, no terms POST; the new password signs in after the gap",
    lambda: S("E2.tap")["outcome"] == "stale" and not fake_terms("E2.fake")
    and S("E2.p2")["password_posts"] > S("E2.p2")["before"] and S("E2.terms.done")["ok"],
    lambda: f"tap {S('E2.tap')['outcome']}, terms POSTs {len(fake_terms('E2.fake'))}")


def e3_order():
    tp = fake_terms("E3.fake")
    save = S("E3.save")
    return len(tp) == 1 and save["t1"] > tp[0]["at"] and S("E3.tap")["outcome"] in ("accepted", "finishing")


row("accept-tapfirst", "§1.7.4 tap before a same-value save: one terms POST, Accept done, the save committed after "
    "it; signed in with no further password sign-in",
    lambda: e3_order() and S("E3.ok.done")["ok"] and S("E3.p3")["password_posts"] == S("E3.p3")["before"],
    lambda: f"tap {S('E3.tap')['outcome']} ({S('E3.tap')['secs']} s), terms POSTs {len(fake_terms('E3.fake'))}, "
            f"save done +{round(S('E3.save')['t1'] - fake_terms('E3.fake')[0]['at'], 2)} s after the POST; "
            f"card {S('E3.ok.done')['last'].get('state')}; password POSTs {S('E3.p3')}")


SIGNIN_TITLE = "Can't sign in to SmartHQ"


def pushes(label, prefix):
    """The sign-in pushes the hub handed to ntfy (the fake's sink) in a window, and those whose body starts with
    ``prefix``. The sink also gets the hub's own pushes (an appliance with no fresh readings); those aren't
    the connector's and aren't counted."""
    got = [n for n in S(label) if n["title"].endswith(SIGNIN_TITLE)]
    return [n for n in got if n["body"].startswith(prefix)], got


TERMS_BODY, SIGNED_OUT_BODY = "GE wants its updated terms", "The hub is signed out of SmartHQ"
row("accept-pushes", "§1.7.4/§1.3 one sign-in push per state entry not caused by a tap: needs_terms at E0 (install), "
    "E1 and E2 (each new password); none for taps (E3); each push sent once (no retry); tap audit carries the "
    "admin, no challenge",
    lambda: len(pushes("E.ntfy", TERMS_BODY)[0]) == 3 == len(pushes("E.ntfy", "")[1])
    and ops("E.ops", "notify.phone:ok") == 3 and not any(n["click"] for n in S("E.ntfy"))
    and not S("E.ops")["tap_audit_bad"],
    lambda: f"ntfy {[(round(n['at']), n['body'][:30]) for n in S('E.ntfy')]}; notify.phone calls "
            f"{ops('E.ops', 'notify.phone:ok')}; taps {S('E.ops')['taps']}")


# -- F. MFA
def ge_calls(label):
    return [e["what"] for e in S(label) if e["what"].startswith(("POST /account", "GET /account", "password_post",
                                                                  "POST /oauth2/terms"))]


row("mfa-entry", "§1.8.3/§1.8.6 a revoked token (GE refuses the refresh) signs in again by itself, once, and lands "
    "on MFA (Send code)",
    lambda: S("F0.revoke")["running_during_revoke"] is False and S("F0.revoke")["queue"] == [400]
    and S("F0.aged")["running"] is False and S("F0.aged")["result"]["aged"] >= 1
    and S("F1.p1")["password_posts"] == S("F1.p1")["before"] + 1 and S("F1.refresh")["queue"] == []
    and S("F1.mfa.done")["ok"],
    lambda: f"revoke {S('F0.revoke')}; budget {S('F0.aged')}; password POSTs {S('F1.p1')}; after {S('F1.refresh')}; "
            f"card {S('F1.mfa.done')['last'].get('text', '')[:90]!r}")
row("mfa-stalledsend", "§1.8.6 Send stalled past the hub's timeout: no_answer; nothing goes to GE afterwards",
    lambda: S("F2.tap")["outcome"] == "no_answer" and not ge_calls("F2.fake"),
    lambda: f"tap {S('F2.tap')['outcome']} after {S('F2.tap')['secs']} s; GE calls after {ge_calls('F2.fake')}")
row("mfa-notlan", "§1.8.8 a tap from off the home network (public peer, XFF, CF): not_lan, challenge untouched",
    lambda: all(S(f"F3.{v}")["outcome"] == "not_lan" and not S(f"F3.{v}")["consumed"] for v in ("public", "xff", "cf")),
    lambda: {v: (S(f"F3.{v}")["outcome"], S(f"F3.{v}")["consumed"]) for v in ("public", "xff", "cf")})
row("mfa-savefirst", "§1.8.6 save (new password) before the Send tap: stale, nothing sent; new sign-in after the gap",
    lambda: S("F4.tap")["outcome"] == "stale" and not ge_calls("F4.fake")
    and S("F4.p2")["password_posts"] > S("F4.p2")["before"] and S("F4.mfa.done")["ok"],
    lambda: f"tap {S('F4.tap')['outcome']}; GE calls {ge_calls('F4.fake')}")


def f5_ok():
    calls = ge_calls("F5.fake")
    b = [e for e in S("F5.fake") if e["what"].endswith("sendtotp/process")]
    return (S("F5.tap")["outcome"] == "sent" and calls.count("password_post callback=ok") == 1
            and calls.count("GET /account/active/security/verify/options") == 1
            and calls.count("POST /account/active/security/verify/sendtotp") == 1 and len(b) == 1
            and S("F5.save")["t1"] > b[0]["at"] and S("F5.code.done")["ok"])


row("mfa-tapfirst", "§1.8.6 Send tapped before a same-value save: one password sign-in, chooser, A, B; the save "
    "after it; code stage",
    f5_ok, lambda: f"tap {S('F5.tap')['outcome']}; GE calls {ge_calls('F5.fake')}")
row("mfa-stalledverify", "§1.8.6 Verify stalled past the hub's timeout: no_answer; no verify POST afterwards",
    lambda: S("F6.tap")["outcome"] == "no_answer" and not ge_calls("F6.fake") and S("F6.code.done")["ok"],
    lambda: f"tap {S('F6.tap')['outcome']} after {S('F6.tap')['secs']} s; GE calls {ge_calls('F6.fake')}")
row("mfa-wrongcode", "§1.8.6 wrong code (spaces, CRLF): wrong_code; the reply never carries it",
    lambda: S("F7.tap")["outcome"] == "wrong_code" and not S("F7.tap")["reply_has_wrong_code"],
    lambda: f"{S('F7.tap')['outcome']}, in reply {S('F7.tap')['reply_has_wrong_code']}")
row("mfa-goodcode", "§1.8.6 right code: finishing, then signed in (ok); one verify POST",
    lambda: S("F8.tap")["outcome"] in ("finishing", "accepted") and S("F8.ok.done")["ok"]
    and ge_calls("F8.fake").count("POST /account/active/security/verify/totpcode/process") == 1
    and not S("F8.tap")["reply_has_good_code"],
    lambda: f"{S('F8.tap')['outcome']} -> {S('F8.ok.done')['last'].get('state')}; GE calls {ge_calls('F8.fake')}")
row("mfa-pushes", "§1.8.6/§1.3 one signed_out push for the revoked token; none for the new password (mfa_reason "
    "first) or any tap; each push sent once; tap audit carries the admin, never a challenge or code",
    lambda: len(pushes("F.ntfy", SIGNED_OUT_BODY)[0]) == 1 == len(pushes("F.ntfy", "")[1])
    and ops("F.ops", "notify.phone:ok") == 1 and not any(n["click"] for n in S("F.ntfy"))
    and not S("F.ops")["tap_audit_bad"],
    lambda: f"ntfy {[(round(n['at']), n['body'][:34]) for n in S('F.ntfy')]}; notify.phone calls "
            f"{ops('F.ops', 'notify.phone:ok')}; taps {S('F.ops')['taps']}")
row("mfa-sweep", "R9-1: the wrong code in no log, database, /data or reply",
    lambda: S("F9.sweep")["hits"] == [] and S("F9.sweep")["sql_bytes"] > 10000 and len(S("F9.sweep")["files"]) == 6,
    lambda: f"searched {S('F9.sweep')['files']} (sql {S('F9.sweep')['sql_bytes']} B, /data "
            f"{S('F9.sweep')['data_bytes']} B): hits {S('F9.sweep')['hits']}")
print("\n".join(lines))
fails = sum(1 for x in lines if " FAIL " in x)
print(f"hub stage: {sum(1 for x in lines if ' PASS ' in x)} PASS, {fails} FAIL")
