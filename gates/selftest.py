"""Fail-closed self-test for the harness (review items: exit status, unknown modes, the recorded run's x1 and
300 s outage, missing evidence). Builder only; needs real run dirs to mutate, never changes them.

    python3 gates/selftest.py [--dry <dry run dir>] [--recorded <recorded run dir>]

For each base run: the unchanged copy must give RESULT PASS and exit 0. Each mutation is applied to a fresh
copy and must give RESULT FAIL and a non-zero exit (2 for an unknown mode). Then run_gates.sh and cleanup.sh
are started with bad arguments or while the host lock is held, and must refuse before doing anything.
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
    ("foreign CONNECT (fake saw it)", lambda d: stats_edit(d, lambda s: s["hosts"].update({"evil.example:443": 1})), BOTH),
    ("foreign CONNECT (gateway refused)", lambda d: edit(d, "gateway.log", lambda t: t + "x INFO gateway refused: CONNECT evil.example:443\n"), BOTH),
    ("secret in a log", lambda d: edit(d, "app.log", lambda t: t + "hunter2-Pw\n"), BOTH),
    ("speed x4 (fake)", lambda d: stats_edit(d, lambda s: s.update(speed=4.0)), REC),
    ("speed x4 (header)", lambda d: edit(d, "gate.log", lambda t: t.replace("(speed x1,", "(speed x4,", 1)), REC),
    ("outage 60 s", lambda d: edit(d, "gate.log", lambda t: gate_offset(
        t, r"^ok: hub back", lambda o: offset_of(d, r"^stopping the hub") + 60)), REC),
    ("outage not observed", lambda d: edit(d, "gate.log", lambda t: t.replace("ok: hub back", "hub not back")), BOTH),
    ("finish before the outage", lambda d: finish_at(d, lambda a: t0(d) + offset_of(d, r"^stopping the hub") - 100), BOTH),
    ("finish after the outage", lambda d: finish_at(d, lambda a: t0(d) + offset_of(d, r"^ok: hub back") + 100), BOTH),
    ("sample span 1 h", lambda d: edit(d, "samples.csv", lambda t: "\n".join(t.splitlines()[:721]) + "\n"), REC),
    ("not a digest ref", lambda d: (d / "candidate.txt").write_text("smarthq-m4:candidate sha256:0\n"), REC),
    ("hub row FAIL", lambda d: edit(d, "hub/summary.txt", lambda t: re.sub(r"^(\S+\s+)PASS", r"\1FAIL", t, count=1, flags=re.M)), DRY),
    ("hub row missing", lambda d: edit(d, "hub/summary.txt", lambda t: "\n".join(
        l for i, l in enumerate(t.splitlines()) if i != 0) + "\n"), DRY),
    ("hub summary missing", lambda d: drop(d, "hub/summary.txt"), DRY),
    ("app mode rc 1", lambda d: edit(d, "app_mode.txt", lambda t: t.replace("rc 0", "rc 1")), DRY),
]


def run_cases(base, mode, tmp):
    d = tmp / f"{mode}-base" / base.name
    copy_run(base, d)
    rc, res = summarize(d)
    case(f"{mode}: unchanged", rc == 0 and res.startswith("RESULT PASS"), f"rc {rc}; {res[:150]}")
    for i, (name, fn, modes) in enumerate(MUTATIONS):
        if mode not in modes:
            continue
        d = tmp / f"{mode}-{i}" / base.name
        copy_run(base, d)
        fn(d)
        rc, res = summarize(d)
        want = 2 if name == "unknown mode" else 1
        case(f"{mode}: {name}", rc == want and res.startswith("RESULT FAIL"), f"rc {rc}; {res[:150]}")


def refusals(tmp):
    """run_gates.sh and cleanup.sh refuse before doing anything: bad mode, a recorded run that isn't the plan's,
    and while another run holds the host lock."""
    env = dict(os.environ, GATE_WORK=str(tmp / "work"), GATE_LOCK=str(tmp / "lock"))
    env.pop("GATE_LOCK_HELD", None)

    def rg(extra, want, name):
        r = subprocess.run(["bash", str(HERE / "run_gates.sh")], env=dict(env, **extra), capture_output=True,
                           text=True, timeout=60)
        out_dir = tmp / "work" / "gates" / "out"
        made = sorted(p.name for p in out_dir.iterdir()) if out_dir.exists() else []
        case(name, r.returncode == want and not made, f"rc {r.returncode} (want {want}); run dirs {made}; "
             f"{(r.stderr or r.stdout).strip().splitlines()[-1][:110] if (r.stderr or r.stdout).strip() else ''}")

    rg({"MODE": "bogus"}, 2, "run_gates: unknown mode")
    rg({"MODE": "recorded", "CANDIDATE": "smarthq-m4:candidate"}, 2, "run_gates: recorded without digest")
    D = "ghcr.io/x/y@sha256:" + "0" * 64
    rg({"MODE": "recorded", "CANDIDATE": D, "SPEED": "4"}, 2, "run_gates: recorded x4")
    rg({"MODE": "recorded", "CANDIDATE": D, "BROKER_STOP_S": "60"}, 2, "run_gates: recorded 60 s stop")
    rg({"MODE": "recorded", "CANDIDATE": D, "DURATION_S": "600"}, 2, "run_gates: recorded 10 min")
    holder = subprocess.Popen(["flock", str(tmp / "lock"), "sleep", "60"])
    try:
        import time
        time.sleep(0.5)
        rg({"MODE": "dry"}, 3, "run_gates: lock held")
        r = subprocess.run(["bash", str(HERE / "cleanup.sh"), "gate-20000101000000-deadbeef", str(tmp / "nopid")],
                           env=env, capture_output=True, text=True, timeout=60)
        case("cleanup: lock held", r.returncode == 3 and "REFUSING" in r.stderr, f"rc {r.returncode}; {r.stderr.strip()[:110]}")
    finally:
        holder.kill()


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
