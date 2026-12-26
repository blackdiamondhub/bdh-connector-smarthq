"""Fail-closed self-test for the harness (review items: exit status, unknown modes, the recorded run's x1 and
300 s outage, missing evidence). Builder only; needs real run dirs to mutate, never changes them.

    python3 gates/selftest.py [--dry <dry run dir>] [--recorded <recorded run dir>]

For each base run: the unchanged copy must give RESULT PASS and exit 0. Each mutation is applied to a fresh
copy and must give RESULT FAIL and a non-zero exit (2 for an unknown mode). Hub-stage mutations edit hub/steps.txt,
re-run hubeval.py (as hub_stage.sh does) and must also turn their own row FAIL. Then run_gates.sh and cleanup.sh
are started with bad arguments, another lock path, or while the fixed host lock is held, and must refuse before
doing anything; cleanup must still run under the lock its caller actually holds.
Prints one line per case and exits 1 if any case is wrong."""
import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
SKIP_DIRS = {"extra", "pkg", "certs", "sweep"}      # big or read-only: linked, never copied
results = []


def copy_run(src, dst):
    dst.mkdir(parents=True)
    for p in src.iterdir():
        if p.is_dir() and p.name in SKIP_DIRS:
            os.symlink(p, dst / p.name)
        elif p.is_dir():
            shutil.copytree(p, dst / p.name, ignore=shutil.ignore_patterns("*.tar", "sweep"))
        elif p.stat().st_size < 64 * 2 ** 20:
            shutil.copy2(p, dst / p.name)


def summarize(d):
    r = subprocess.run([sys.executable, str(HERE / "summarize.py"), str(d)], capture_output=True, text=True)
    last = [l for l in r.stdout.splitlines() if l.startswith("RESULT ")]
    return r.returncode, (last[-1] if last else "no RESULT line") + (r.stderr.strip()[-200:] if r.returncode not in (0, 1, 2) else "")


def case(name, ok, detail):
    results.append(ok)
    print(f"{'ok  ' if ok else 'BAD '} {name:<34} {detail}")


# -- mutations: (name, fn(run dir), modes it applies to) ---------------------------------------------------
def edit(d, name, fn):
    p = d / name
    p.write_text(fn(p.read_text(errors="replace")))


def drop(d, name):
    p = d / name
    if p.exists():
        p.unlink()


def stats_edit(d, fn):
    p = d / "fakege_stats.json"
    s = json.loads(p.read_text())
    fn(s)
    p.write_text(json.dumps(s))


def gate_offset(text, pattern, new):
    """Change the +Ns offset of the first gate.log line whose message matches ``pattern``."""
    out, done = [], False
    for line in text.splitlines():
        m = re.match(r"(\[\d\d:\d\d:\d\d \+)(\d+)(s\] )(.*)", line)
        if not done and m and re.search(pattern, m.group(4)):
            line = f"{m.group(1)}{new(int(m.group(2)))}{m.group(3)}{m.group(4)}"
            done = True
        out.append(line)
    return "\n".join(out) + "\n"


def offset_of(d, pattern):
    for line in (d / "gate.log").read_text(errors="replace").splitlines():
        m = re.match(r"\[\d\d:\d\d:\d\d \+(\d+)s\] (.*)", line)
        if m and re.search(pattern, m.group(2)):
            return int(m.group(1))
    raise KeyError(pattern)


def audit_edit(d, fn):
    p = d / "hub_phases.txt"
    out = []
    for line in p.read_text().splitlines():
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[1] == "audit":
            a = json.loads(parts[2])
            fn(a)
            line = f"{parts[0]} audit {json.dumps(a)}"
        out.append(line)
    p.write_text("\n".join(out) + "\n")


def dup_push(a):
    e = [x for x in a["entries"] if x[1] == "alerts.push"]
    a["entries"].append(list(e[0]))


def deny_push(a):
    for x in a["entries"]:
        if x[1] == "alerts.push":
            x[2] = False


def no_push(a):
    a["entries"] = [x for x in a["entries"] if x[1] != "alerts.push"]


def push_before_restart(d):
    """Move the push's audit time to 3 s before the restart call (outage.json start_called)."""
    import datetime as _dt
    w1 = json.loads((d / "outage.json").read_text())["start_called"]
    iso = _dt.datetime.fromtimestamp(int(w1) - 3, _dt.timezone.utc).isoformat()

    def fn(a):
        for x in a["entries"]:
            if x[1] == "alerts.push":
                x[0] = iso
    audit_edit(d, fn)


def finish_at(d, shift):
    def fn(s):
        for e in s["events"]:
            if re.match(r"delta t=\S+ \S+ 0x2000=04\b", e["what"]):
                e["at"] = shift(e["at"])
    stats_edit(d, fn)


def t0(d):
    return int((d / "t0.txt").read_text().split()[0]) if (d / "t0.txt").exists() else int(
        __import__("datetime").datetime.strptime(d.name[:15], "%Y%m%d-%H%M%S")
        .replace(tzinfo=__import__("datetime").timezone.utc).timestamp())


def json_edit(d, name, fn):
    p = d / name
    v = json.loads(p.read_text())
    fn(v)
    p.write_text(json.dumps(v))


def outage_edit(d, fn):
    json_edit(d, "outage.json", fn)


def window(d):
    o = json.loads((d / "outage.json").read_text())
    return o["stop_confirmed"], o["start_called"]


def manifest(d, fn):
    """extra/ is a link to the real run's: replace it with a private copy before touching the manifest."""
    real = (d / "extra").resolve()
    (d / "extra").unlink()
    (d / "extra").mkdir()
    if (real / "bdh-app.json").exists():
        shutil.copy2(real / "bdh-app.json", d / "extra" / "bdh-app.json")
    fn(d / "extra" / "bdh-app.json")


def set_cap(mb):
    def fn(p):
        m = json.loads(p.read_text())
        (m["manifest"] if "manifest" in m and "memory_mb" not in m else m)["memory_mb"] = mb
        p.write_text(json.dumps(m))
    return fn


def container_cap(d, mb):
    def fn(v):
        v[0]["HostConfig"]["Memory"] = mb * 2 ** 20
    json_edit(d, "app_inspect.json", fn)


def hub_lines(d, fn):
    edit(d, "hub/summary.txt", lambda t: "\n".join(fn(t.splitlines())) + "\n")


def first_pass(lines):
    return next(l for l in lines if re.match(r"\S+\s+PASS ", l))


# -- hubeval-level: edit hub/steps.txt, re-run hubeval.py into hub/summary.txt (as hub_stage.sh does) ---------
def steps_edit(d, label, fn):
    p = d / "hub" / "steps.txt"
    out = []
    for line in p.read_text().splitlines():
        lab, _, raw = line.partition(" ")
        if lab == label:
            v = json.loads(raw)
            v = fn(v) or v
            line = f"{lab} {json.dumps(v)}"
        out.append(line)
    p.write_text("\n".join(out) + "\n")


def S(d, label):
    v = None
    for line in (d / "hub" / "steps.txt").read_text().splitlines():
        lab, _, raw = line.partition(" ")
        if lab == label:
            v = json.loads(raw)
    return v


def rehub(d):
    r = subprocess.run([sys.executable, str(HERE / "hubeval.py"), str(d)], capture_output=True, text=True)
    (d / "hub" / "summary.txt").write_text(r.stdout)


def hubmut(row, fn):
    """A hub-stage mutation: fn(d) edits steps.txt; hubeval re-runs; ``row`` must turn FAIL."""
    def go(d):
        fn(d)
        rehub(d)
    go.row = row
    return go


def gen_other(d, L):
    g = S(d, f"{L}.off")["gen"]

    def fn(v):
        for r in v["rows"]:
            if r[0] == "popup" and len(r) >= 8:
                r[7] = g + 1000
    steps_edit(d, f"{L}.held", fn)


def add_ops(L, key):
    return lambda d: steps_edit(d, f"{L}.ops", lambda v: v["counts"].update({key: v["counts"].get(key, 0) + 1}))


def d4_new_gen_row(d):
    g = S(d, "D4.on")["gen"]
    h = [r for r in S(d, "D4.held")["rows"] if r[0] == "popup"][0]
    steps_edit(d, "D4.after", lambda v: v["rows"].append(h[:7] + [g] + h[8:]))


def d3_sent(d):
    k = [r for r in S(d, "D3.held")["rows"] if r[0] == "popup" and r[3] == "pending"][0][5]
    steps_edit(d, "D3.after", lambda v: v["sent"].append(k))


def between_commit_and_response(L, what):
    """Move the tap's vendor POST to just after the save's commit ended but before the save's response: the old
    rule (POST before the save's response) passes it; the transaction-side rule must not."""
    def fn(d):
        s = S(d, f"{L}.save")
        if s["t1"] - s["commit_t1"] < 0.002:
            # the response and the commit's end share a millisecond in this run: make room by moving the response
            # 10 ms later (a response always follows its commit), so a POST can sit between them
            def later(v):
                v["t1"] = round(v["commit_t1"] + 0.010, 4)
            steps_edit(d, f"{L}.save", later)
            s = S(d, f"{L}.save")
        at = round(s["commit_t1"] + (s["t1"] - s["commit_t1"]) / 2, 4)
        assert s["commit_t1"] < at < s["t1"], (s["commit_t1"], at, s["t1"])

        def ev(v):
            for e in v:
                if e["what"].endswith(what):
                    e["at"] = at
        steps_edit(d, f"{L}.fake", ev)
    return fn


def no_commit(L):
    return lambda d: steps_edit(d, f"{L}.save", lambda v: v.pop("commit_t0", None))


def l1_slow(d):
    steps_edit(d, "L1.tap", lambda v: v.update(t1=v["t1"] + 5))


def l1_unlanded(d):
    b = S(d, "L1.before")
    steps_edit(d, "L1.after", lambda v: v.update(records=b["records"]))


def l1_vendor(d):
    t = S(d, "L1.tap")["t0"] + 0.1
    steps_edit(d, "F8.fake", lambda v: v.append({"at": t, "what": "POST /account/active/security/verify/totpcode/process"}))


def l1_auto(d):
    def fn(v):
        for e in v:
            if e["what"] == "code_grant released by control":
                e["what"] = "code_grant released auto"
    steps_edit(d, "F8.fake", fn)


def f8_echo(d):
    """b3: the dry Verify gate must see GE's recorded state-less 302, not a callback carrying our state."""
    def fn(v):
        for e in v:
            if e["what"].startswith("callback "):
                e["what"] = "callback echo keys=code,expires_in,state"
    steps_edit(d, "F8.fake", fn)


def f8_no_callback(d):
    steps_edit(d, "F8.fake", lambda v: v.__setitem__(slice(None), [e for e in v if not e["what"].startswith("callback ")]))


BOTH, REC, DRY = ("dry", "recorded"), ("recorded",), ("dry",)
MUTATIONS = [
    ("unknown mode", lambda d: (d / "mode.txt").write_text("bogus\n"), BOTH),
    ("end spec FAIL", lambda d: (d / "gspec_end.txt").write_text("G-spec: FAIL\n- ENV FOO=1\n"), BOTH),
    ("end spec missing", lambda d: drop(d, "gspec_end.txt"), BOTH),
    ("start spec missing", lambda d: drop(d, "gspec.txt"), BOTH),
    ("samples missing", lambda d: drop(d, "samples.csv"), BOTH),
    ("audit missing", lambda d: edit(d, "hub_phases.txt", lambda t: "\n".join(
        l for l in t.splitlines() if " audit " not in l) + "\n"), BOTH),
    ("app log missing", lambda d: drop(d, "app.log"), BOTH),
    ("gateway log missing", lambda d: drop(d, "gateway.log"), BOTH),
    ("fake stats missing", lambda d: drop(d, "fakege_stats.json"), BOTH),
    ("G-finish duplicate push", lambda d: audit_edit(d, dup_push), BOTH),
    ("G-finish denied push", lambda d: audit_edit(d, deny_push), BOTH),
    ("G-finish no push", lambda d: audit_edit(d, no_push), BOTH),
    ("G-finish push before the restart call", push_before_restart, BOTH),
    ("hub back not observed", lambda d: edit(d, "gate.log", lambda t: t.replace("ok: hub back", "hub not back")), BOTH),
    ("foreign CONNECT (fake saw it)", lambda d: stats_edit(d, lambda s: s["hosts"].update({"evil.example:443": 1})), BOTH),
    ("foreign CONNECT (gateway refused)", lambda d: edit(d, "gateway.log", lambda t: t + "x INFO gateway refused: CONNECT evil.example:443\n"), BOTH),
    ("secret in a log", lambda d: edit(d, "app.log", lambda t: t + "hunter2-Pw\n"), BOTH),
    # memory cap: the verified 96, from the manifest and on the container; no fallback
    ("manifest missing", lambda d: manifest(d, lambda p: p.unlink()), BOTH),
    ("manifest cap 128", lambda d: manifest(d, set_cap(128)), BOTH),
    ("container cap 128", lambda d: container_cap(d, 128), BOTH),
    # outage window: outage.json, confirmed stop -> restart call
    ("outage.json missing", lambda d: drop(d, "outage.json"), BOTH),
    ("outage stop not confirmed", lambda d: outage_edit(d, lambda o: o.update(running_after_stop=True)), BOTH),
    ("outage 60 s", lambda d: outage_edit(d, lambda o: o.update(start_called=o["stop_confirmed"] + 60)), REC),
    ("finish before the confirmed stop", lambda d: finish_at(d, lambda a: window(d)[0] - 2), BOTH),
    ("finish after the restart call", lambda d: finish_at(d, lambda a: window(d)[1] + 2), BOTH),
    ("speed x4 (fake)", lambda d: stats_edit(d, lambda s: s.update(speed=4.0)), REC),
    ("speed x4 (header)", lambda d: edit(d, "gate.log", lambda t: t.replace("(speed x1,", "(speed x4,", 1)), REC),
    ("sample span 1 h", lambda d: edit(d, "samples.csv", lambda t: "\n".join(t.splitlines()[:721]) + "\n"), REC),
    ("not a digest ref", lambda d: (d / "candidate.txt").write_text("smarthq-m4:candidate sha256:0\n"), REC),
    # hub-mode ids: each expected id exactly once and PASS
    ("hub row FAIL", lambda d: edit(d, "hub/summary.txt", lambda t: re.sub(r"^(\S+\s+)PASS", r"\1FAIL", t, count=1, flags=re.M)), DRY),
    ("hub row missing", lambda d: hub_lines(d, lambda ls: [l for l in ls if not l.startswith("lock-overlap ")]), DRY),
    ("31 PASS lines, one id twice", lambda d: hub_lines(d, lambda ls: [
        first_pass(ls) if l.startswith("lock-overlap ") else l for l in ls]), DRY),
    ("hub row duplicated", lambda d: hub_lines(d, lambda ls: ls + [first_pass(ls)]), DRY),
    ("hub row unknown id", lambda d: hub_lines(d, lambda ls: ls + ["bogus-row        PASS  x :: y"]), DRY),
    ("INFO row turned PASS", lambda d: hub_lines(d, lambda ls: [
        l.replace(" INFO ", " PASS ", 1) if l.startswith("crash-unit ") else l for l in ls]), DRY),
    ("hub summary missing", lambda d: drop(d, "hub/summary.txt"), DRY),
    ("app mode rc 1", lambda d: edit(d, "app_mode.txt", lambda t: t.replace("rc 0", "rc 1")), DRY),
    # hubeval-level (steps.txt), each must fail its own row
    ("D3 held row: other binding_gen", hubmut("crash-disconnect", lambda d: gen_other(d, "D3")), DRY),
    ("D3 denied alerts.push", hubmut("crash-disconnect", add_ops("D3", "alerts.push:denied")), DRY),
    ("D3 held key was sent", hubmut("crash-disconnect", d3_sent), DRY),
    ("D4 held row: other binding_gen", hubmut("crash-rebind", lambda d: gen_other(d, "D4")), DRY),
    ("D4 row for the new binding", hubmut("crash-rebind", d4_new_gen_row), DRY),
    ("D4 denied alerts.push", hubmut("crash-rebind", add_ops("D4", "alerts.push:denied")), DRY),
    ("E3 terms POST after the commit", hubmut("accept-tapfirst-newpw",
                                             between_commit_and_response("E3", "POST /oauth2/terms/accept")), DRY),
    ("E4 terms POST after the commit", hubmut("accept-tapfirst-same",
                                             between_commit_and_response("E4", "POST /oauth2/terms/accept")), DRY),
    ("E3 commit not observed", hubmut("accept-tapfirst-newpw", no_commit("E3")), DRY),
    ("F5 B after the commit", hubmut("mfa-tapfirst", between_commit_and_response("F5", "sendtotp/process")), DRY),
    ("F5 commit not observed", hubmut("mfa-tapfirst", no_commit("F5")), DRY),
    ("L1 B errors 5 s late", hubmut("lock-overlap", l1_slow), DRY),
    ("L1 A's write didn't land", hubmut("lock-overlap", l1_unlanded), DRY),
    ("L1 vendor call in B's window", hubmut("lock-overlap", l1_vendor), DRY),
    ("L1 no blocked vault wait", hubmut("lock-overlap", lambda d: steps_edit(d, "L1.watch", lambda v: v.update(waits={}))), DRY),
    ("L1 stall auto-released", hubmut("lock-overlap", l1_auto), DRY),
    ("L1 B not held", hubmut("lock-overlap", lambda d: steps_edit(d, "L1.race", lambda v: v.update(held=False))), DRY),
    ("F8 Verify answered with the echoed state", hubmut("mfa-goodcode", f8_echo), DRY),
    ("F8 Verify answered with no callback noted", hubmut("mfa-goodcode", f8_no_callback), DRY),
]


def run_cases(base, mode, tmp):
    d = tmp / f"{mode}-base" / base.name
    copy_run(base, d)
    rc, res = summarize(d)
    case(f"{mode}: unchanged", rc == 0 and res.startswith("RESULT PASS"), f"rc {rc}; {res[:150]}")
    shutil.rmtree(d.parent, ignore_errors=True)
    if mode == "dry":  # hubeval re-run on the unchanged steps must give the same rows
        d2 = tmp / "dry-rehub" / base.name
        copy_run(base, d2)
        rehub(d2)
        same = (d2 / "hub" / "summary.txt").read_text() == (base / "hub" / "summary.txt").read_text()
        rc, res = summarize(d2)
        case("dry: hubeval re-run unchanged", same and rc == 0, f"same rows {same}; rc {rc}; {res[:110]}")
        shutil.rmtree(d2.parent, ignore_errors=True)
    for i, (name, fn, modes) in enumerate(MUTATIONS):
        if mode not in modes:
            continue
        d = tmp / f"{mode}-{i}" / base.name
        copy_run(base, d)
        try:
            fn(d)
        except Exception as exc:  # noqa: BLE001 - a mutation that can't apply is a broken case, not a pass
            case(f"{mode}: {name}", False, f"mutation failed: {type(exc).__name__}: {exc}"[:150])
            shutil.rmtree(d.parent, ignore_errors=True)
            continue
        rc, res = summarize(d)
        want = 2 if name == "unknown mode" else 1
        row = getattr(fn, "row", None)
        row_fail = True
        if row:
            hs = (d / "hub" / "summary.txt").read_text()
            row_fail = re.search(rf"^{re.escape(row)}\s+FAIL ", hs, re.M) is not None
            others = [l.split()[0] for l in hs.splitlines() if re.match(r"\S+\s+FAIL ", l)]
            res = f"{row} FAIL {row_fail} (failed rows {others}); " + res
        case(f"{mode}: {name}", rc == want and "RESULT FAIL" in res and row_fail, f"rc {rc}; {res[:190]}")
        shutil.rmtree(d.parent, ignore_errors=True)  # one copy at a time: a run is ~70 MB, builder's disk is small


LOCK = "/tmp/bdh-smarthq-gates.lock"


def refusals(tmp):
    """run_gates.sh and cleanup.sh refuse before doing anything: bad mode, a recorded run that isn't the plan's, a
    lock path other than the fixed one, and while another run holds the fixed host lock (cleanup can't be talked
    past it by GATE_LOCK_HELD=1 or an fd 9 open on some other file)."""
    env = dict(os.environ, GATE_WORK=str(tmp / "work"))
    env.pop("GATE_LOCK_HELD", None)
    env.pop("GATE_LOCK", None)
    nobody = "gate-20000101000000-deadbeef"

    def rg(extra, want, name):
        r = subprocess.run(["bash", str(HERE / "run_gates.sh")], env=dict(env, **extra), capture_output=True,
                           text=True, timeout=60)
        out_dir = tmp / "work" / "gates" / "out"
        made = sorted(p.name for p in out_dir.iterdir()) if out_dir.exists() else []
        case(name, r.returncode == want and not made, f"rc {r.returncode} (want {want}); run dirs {made}; "
             f"{(r.stderr or r.stdout).strip().splitlines()[-1][:110] if (r.stderr or r.stdout).strip() else ''}")

    def cl(shell_prefix, extra, want, name, expect=None):
        r = subprocess.run(["bash", "-c", f"{shell_prefix} bash {HERE / 'cleanup.sh'} {nobody} {tmp / 'nopid'}"],
                           env=dict(env, **extra), capture_output=True, text=True, timeout=60)
        out = (r.stderr + r.stdout).strip()
        case(name, r.returncode == want and (expect is None or expect in out), f"rc {r.returncode} (want {want}); "
             f"{out.splitlines()[-1][:110] if out else ''}")

    rg({"MODE": "bogus"}, 2, "run_gates: unknown mode")
    rg({"MODE": "recorded", "CANDIDATE": "smarthq-m4:candidate"}, 2, "run_gates: recorded without digest")
    D = "ghcr.io/x/y@sha256:" + "0" * 64
    rg({"MODE": "recorded", "CANDIDATE": D, "SPEED": "4"}, 2, "run_gates: recorded x4")
    rg({"MODE": "recorded", "CANDIDATE": D, "BROKER_STOP_S": "60"}, 2, "run_gates: recorded 60 s stop")
    rg({"MODE": "recorded", "CANDIDATE": D, "DURATION_S": "600"}, 2, "run_gates: recorded 10 min")
    rg({"MODE": "dry", "GATE_LOCK": str(tmp / "other.lock")}, 2, "run_gates: other GATE_LOCK path")
    free = subprocess.run(["flock", "-n", LOCK, "true"]).returncode == 0
    if not free:
        case("fixed lock free for the test", False, f"{LOCK} is held (a real run going?): lock cases not run")
        return
    # the inherited-lock path works: fd 9 holding the fixed lock -> cleanup re-locks it and runs (nothing to remove)
    cl(f"exec 9>{LOCK}; flock -n 9 &&", {}, 0, "cleanup: inherits the held lock", "0 labelled resources left")
    # -o: flock itself holds the lock (not the sleep), so killing it frees the lock at once
    holder = subprocess.Popen(["flock", "-o", LOCK, "sleep", "60"])
    try:
        import time
        time.sleep(0.5)
        rg({"MODE": "dry"}, 3, "run_gates: lock held")
        cl("", {}, 3, "cleanup: lock held", "REFUSING")
        cl("", {"GATE_LOCK_HELD": "1"}, 3, "cleanup: GATE_LOCK_HELD=1, lock held", "REFUSING")
        cl(f"exec 9>{tmp / 'other.lock'};", {}, 3, "cleanup: fd 9 on another file", "REFUSING")
        cl(f"exec 9>{LOCK};", {}, 3, "cleanup: fd 9 on the lock, not holding", "REFUSING")
    finally:
        holder.kill()
        holder.wait()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry")
    ap.add_argument("--recorded")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix="gates-selftest-") as t:
        tmp = pathlib.Path(t)
        for mode, base in (("dry", a.dry), ("recorded", a.recorded)):
            if base:
                run_cases(pathlib.Path(base), mode, tmp)
        refusals(tmp)
    bad = results.count(False)
    print(f"selftest: {len(results) - bad}/{len(results)} cases as expected")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
