"""Gate summary from a run_gates.sh run dir. Prints one line per gate with PASS/FAIL/INFO and the numbers."""
import csv
import datetime
import json
import pathlib
import re
import statistics
import sys

run = pathlib.Path(sys.argv[1])
MB = 2 ** 20
MEMORY_MB = 128
MODE = (run / "mode.txt").read_text().strip() if (run / "mode.txt").exists() else run.name.rsplit("-", 1)[-1]
MODES = ("dry", "recorded")
RECORDED_OUTAGE_S = 300   # plan §5.3 Recorded: the broker down for >= 5 min across the finish, replay x1
RECORDED_SPAN_S = 2 * 3600
HUB_ROWS = 30   # hubeval.py's PASS/FAIL rows (admit 2, fresh 5, crash 7, accept 6, mfa 10): all present and PASS
try:  # the manifest's limit when the run dir has it
    _m = json.loads((run / "extra" / "bdh-app.json").read_text())
    MEMORY_MB = int(_m.get("memory_mb") or (_m.get("manifest") or {}).get("memory_mb") or MEMORY_MB)
except (OSError, ValueError, TypeError):
    pass
lines = []
if MODE not in MODES:
    lines.append(f"{'mode':<10} FAIL  unknown mode {MODE!r} (dry or recorded): no gate is judged")


def t0_epoch():
    """The run's start (gate.log offsets "+Ns" count from it): t0.txt, else the run dir's UTC timestamp."""
    if (run / "t0.txt").exists():
        return int((run / "t0.txt").read_text().split()[0])
    return int(datetime.datetime.strptime(run.name[:15], "%Y%m%d-%H%M%S")
               .replace(tzinfo=datetime.timezone.utc).timestamp())


def gate_log_at(pattern):
    """Epoch of the first gate.log line matching ``pattern``, or None."""
    p = run / "gate.log"
    for line in p.read_text(errors="replace").splitlines() if p.exists() else ():
        m = re.match(r"\[\d\d:\d\d:\d\d \+(\d+)s\] (.*)", line)
        if m and re.search(pattern, m.group(2)):
            return t0_epoch() + int(m.group(1))
    return None


def gate(name, ok, detail):
    lines.append(f"{name:<10} {'PASS' if ok is True else 'FAIL' if ok is False else 'INFO'}  {detail}")


def phase(name):
    found = None
    p = run / "hub_phases.txt"
    for line in p.read_text().splitlines() if p.exists() else ():
        parts = line.split(" ", 2)
        if len(parts) == 3 and parts[1] == name:
            found = json.loads(parts[2])
    return found


rows = list(csv.DictReader(open(run / "samples.csv"))) if (run / "samples.csv").exists() else []
if rows:
    peak = max(int(r["mem_peak"]) for r in rows) / MB
    cur = [int(r["mem_current"]) / MB for r in rows]
    pids = max(int(r["pids_peak"]) for r in rows)
    ooms = max(int(r["oom_kill"] or 0) for r in rows)
    ids = sorted({r["container"] for r in rows})
    gate("G-mem", peak <= 0.75 * MEMORY_MB and ooms == 0,
         f"peak {peak:.1f} MB ({100 * peak / MEMORY_MB:.0f}% of {MEMORY_MB}), median {statistics.median(cur):.1f} MB, "
         f"max current {max(cur):.1f} MB, oom_kill {ooms}, {len(rows)} samples, containers {ids}")
    gate("G-pids", pids <= 64, f"peak {pids}")
    # The memory band for the cap decision (recorded run on D): quantiles of memory.current over the run,
    # and the first vs last 30 min medians, so growth shows.
    srt = sorted(cur)

    def q(p):
        return srt[min(len(srt) - 1, int(p * len(srt)))]
    t = [int(r["epoch"]) for r in rows]
    head = [c for c, e in zip(cur, t) if e - t[0] <= 1800]
    tail = [c for c, e in zip(cur, t) if t[-1] - e <= 1800]
    gate("mem-band", None,
         f"current p5 {q(0.05):.1f} / p50 {q(0.5):.1f} / p95 {q(0.95):.1f} / p99 {q(0.99):.1f} / max {srt[-1]:.1f} MB; "
         f"peak {peak:.1f} MB; first 30 min median {statistics.median(head):.1f} MB, last 30 min median "
         f"{statistics.median(tail):.1f} MB; span {(t[-1] - t[0]) / 3600:.2f} h")
    span = t[-1] - t[0]
else:
    gate("G-mem", False, "no samples")
    gate("G-pids", False, "no samples")
    span = 0
cand = (run / "candidate.txt").read_text().split() if (run / "candidate.txt").exists() else []
if MODE == "recorded":
    gate("recorded-on-D", bool(cand) and "@sha256:" in cand[0] and span >= RECORDED_SPAN_S,
         f"candidate {cand[0] if cand else 'missing'}; sample span {span / 3600:.2f} h (needs a digest ref and "
         f">= {RECORDED_SPAN_S / 3600:.0f} h)")
else:
    gate("candidate", bool(cand), f"{' '.join(cand) or 'missing'}")

raw = (run / "docker_diff.txt").read_text().splitlines() if (run / "docker_diff.txt").exists() else ["? (missing)"]
# Docker's own entries, not app writes: the init binary `init: true` injects, its parent dirs, and the
# mount-point stubs Docker creates for the container's mounts. Anything else in the diff is an app write.
DOCKER_MADE = {"C /usr", "C /usr/sbin", "A /usr/sbin/docker-init"}
mounts = {m.get("Destination") for m in json.loads((run / "app_inspect.json").read_text())[0].get("Mounts") or []} \
    if (run / "app_inspect.json").exists() else set()
diff = [d for d in raw if d.strip() and d.strip() not in DOCKER_MADE and d.split(" ", 1)[-1] not in mounts]
inspect = json.loads((run / "app_inspect.json").read_text())[0] if (run / "app_inspect.json").exists() else {}
ro = (inspect.get("HostConfig") or {}).get("ReadonlyRootfs")
app_log = (run / "app.log").read_text(errors="replace") if (run / "app.log").exists() else ""
fs_errors = re.findall(r"Read-only file system|No space left|Errno 28|PermissionError|Errno 13", app_log)
gate("G-fs", ro is True and not diff and not fs_errors,
     f"read-only root {ro}, docker diff {diff or 'empty'}, write errors in app log {len(fs_errors)}; "
     f"writable: {[m.get('Destination') for m in inspect.get('Mounts') or [] if m.get('RW')]} + tmpfs "
     f"{sorted(((inspect.get('HostConfig') or {}).get('Tmpfs') or {}))}")

stack = (run / "stack.log").read_text(errors="replace") if (run / "stack.log").exists() else ""
inst = [l for l in stack.splitlines() if "smarthq" in l and "port" in l]
gate("G-start", bool(inst), f"app_install passed the supervisor's start gate (start_timeout 30 s): {inst[-1:] or 'no'}; "
     f"timing: {(run / 'gstart.txt').read_text().strip() if (run / 'gstart.txt').exists() else 'n/a'}")

stats = json.loads((run / "fakege_stats.json").read_text()) if (run / "fakege_stats.json").exists() else {}
s, hosts = stats.get("stats", {}), stats.get("hosts", {})
evil = {k: v for k, v in hosts.items() if k.startswith("evil.example")}
ALLOW = {"accounts.brillion.geappliances.com", "api.brillion.geappliances.com",
         "ws-us-west-2.brillion.geappliances.com"}


def evil_hosts_absent(rows):  # every recorded CONNECT (allowed or refused) is to an allowlisted name on 443
    return all(r[0] == "connect" and r[1] in ALLOW and r[3] == 443 for r in rows)
eg = phase("egress") or {}
erows = eg.get("rows") or []
gw_log = (run / "gateway.log").read_text(errors="replace") if (run / "gateway.log").exists() else ""
gw_complete = "INFO gateway " in gw_log.split("\n", 1)[0]   # the boot line: the log covers the whole run
refused = [l for l in gw_log.splitlines() if " refused: " in l]
gate("G-egress", bool(eg.get("pass")) and bool(erows) and not evil and evil_hosts_absent(erows)
     and gw_complete and not refused and s.get("ws_redirects_sent", 0) >= 1,
     f"report rows {[(r[0], r[1], r[3], r[4], r[5]) for r in erows]}; gateway reports {eg.get('reports')}; "
     f"evil.example reached {sum(evil.values())}x; gateway log from boot {gw_complete}, refused CONNECT/requests "
     f"{len(refused)}; password POSTs in the run {s.get('password_posts')} (1 refused at the foreign callback); "
     f"ws 3xx sent {s.get('ws_redirects_sent', 0)}")

adm = phase("admit") or {}
gate("G-admit", bool(adm.get("pass")), json.dumps({k: adm.get(k) for k in (
    "appliances", "proposals_left", "reports_accepted", "controls", "execute_hook",
    "values_on_other_machines")}, default=str) + "; the undeclared-sensor and unbound-machine cases are hub stage A")
fnd = phase("found") or {}
lst = phase("listen") or {}
gate("discover", len(fnd.get("proposals") or []) == 3, f"{fnd.get('proposals')}")
gate("listen", bool(lst.get("ok")), f"{lst}")


def spec_result(name):
    p = run / name
    t = p.read_text() if p.exists() else ""
    return "PASS" if "G-spec: PASS" in t and "FAIL" not in t else ("FAIL" if t else "missing")


spec_start, spec_end = spec_result("gspec.txt"), spec_result("gspec_end.txt")
_labelled = (run / "gspec.txt").exists() and "org.blackdiamondhub.gate-run" in (run / "gspec.txt").read_text()
gate("G-spec", spec_start == "PASS" and spec_end == "PASS",
     f"at start {spec_start}, at end {spec_end}: diff vs the real template, SSL_CERT_FILE + /gate-ca"
     + (" + the run label only" if _labelled else " only (run predates run-ID labels)"))

gate("recorded", s.get("refresh_grants", 0) >= 1 and s.get("ws_connections", 0) >= 3
     and s.get("deltas_published", 0) == 9,
     f"refresh grants {s.get('refresh_grants', 0)}, code grants {s.get('code_grants', 0)}, ws connections "
     f"{s.get('ws_connections', 0)}, snapshots {s.get('snapshot_requests', 0)}, deltas {s.get('deltas_published', 0)}, "
     f"drops {s.get('drops', 0)}, pings {s.get('pings', 0)}, refused api {s.get('refused_api', 0)}, "
     f"final 0x2000 {stats.get('state_2000')}")
aud = phase("audit")
ops = {}
entries = (aud or {}).get("entries") or []
for _, op, ok in entries:
    ops[f"{op}:{'ok' if ok else 'denied'}"] = ops.get(f"{op}:{'ok' if ok else 'denied'}", 0) + 1
gate("audit", None if aud is not None else False, f"smarthq audit ops {ops if aud is not None else 'missing'}")
# Plan §5.3 Recorded: the broker is stopped while a finish is queued; the finish must reach the hub once, as one
# pop-up (alerts.push), after the broker is back. Speech is off here (no speakers in the stack), phone "done" is
# off by default, so the pop-up is the finish's only delivery. A denial or a second pop-up fails.
back = gate_log_at(r"^ok: hub back")
stopped = gate_log_at(r"^stopping the hub")


def hms(epoch):
    return f"{datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc):%H:%M:%S}Z" if epoch else "not observed"


def at(iso):
    return datetime.datetime.fromisoformat(iso).timestamp()


# Recorded mode is the plan's run only: replay x1 (the fake's own speed and the run's header agree) and an
# observed broker outage of >= 300 s (gate.log, stop to back) with the replay's finish (0x2000=04) inside it.
params = json.loads((run / "params.json").read_text()) if (run / "params.json").exists() else {}
_hdr = re.search(r"mode (\w+) \(speed x([\d.]+), broker stop (\d+)s",
                 (run / "gate.log").read_text(errors="replace") if (run / "gate.log").exists() else "")
finish_ev = [e["at"] for e in stats.get("events") or [] if re.match(r"delta t=\S+ \S+ 0x2000=04\b", e["what"])]
outage = (back - stopped) if back and stopped else None
_speeds = {stats.get("speed"), float(_hdr.group(2)) if _hdr else None}
if "speed" in params:
    _speeds.add(params["speed"])
outage_detail = (f"replay speed fake {stats.get('speed')}, header {_hdr and _hdr.group(2)}, params {params.get('speed')}; "
                 f"broker down {outage} s observed (stopped {stopped}, back {back}); finish (0x2000=04) at "
                 f"{finish_ev or 'none'}")
if MODE == "recorded":
    gate("G-outage", _speeds == {1.0} and outage is not None and outage >= RECORDED_OUTAGE_S
         and len(finish_ev) == 1 and stopped <= finish_ev[0] <= back,
         outage_detail + f" (needs x1, >= {RECORDED_OUTAGE_S} s, the finish inside the outage)")
else:
    gate("G-outage", None if outage is not None and finish_ev and stopped <= finish_ev[0] <= back else False,
         outage_detail + " (dry: the finish must fall inside the outage)")
pushes = [(c, ok) for c, op, ok in entries if op == "alerts.push"]
after_ok = [c for c, ok in pushes if ok and back and at(c) >= back - 1]
gate("G-finish", back is not None and len(after_ok) == 1 and len(pushes) == 1,
     f"hub stopped {hms(stopped)}, back {hms(back)}; alerts.push entries "
     f"{pushes or 'none'} (needs exactly one, allowed, after the hub is back); app log: "
     f"{[l for l in app_log.splitlines() if 'queue entry' in l or 'finish' in l][:4]}")

# Secret hygiene: the fake's fixed test secrets must appear in no log.
fake_secrets = ["hunter2-Pw", "RT-SECRET", "AT-SECRET", "AUTHCODE77", "stefan.real@example.com",
                "gate.first@example.com", "JSESS-1"]
hits = {}
for f in ("app.log", "supervisor.log", "gateway.log", "gate.log", "stack.log"):
    p = run / f
    if p.exists():
        t = p.read_text(errors="replace")
        for sec in fake_secrets:
            if sec in t:
                hits[f"{f}:{sec[:4]}…"] = t.count(sec)
gate("secrets", not hits, f"fake secret values in logs: {hits or 'none'}")
tracebacks = app_log.count("Traceback")
gate("app-log", None if app_log else False, f"{len(app_log.splitlines())} lines, {tracebacks} tracebacks")

# App mode and hub mode (dry runs): D's packaged suite, and the hub-stage rows (hubeval.py), each mapped to the plan.
if MODE == "dry":
    am = (run / "app_mode.txt").read_text() if (run / "app_mode.txt").exists() else ""
    gate("app-mode", "rc 0" in am and re.search(r"^OK", am, re.M) is not None,
         f"§5.3 app mode (replay §4.2-4.4, sign-in/Accept/MFA §1.4/§1.7.4/§1.8.6 with MFA pages, crash/handoff, "
         f"freshness) from the image's own site-packages: {' | '.join(am.strip().splitlines()[-4:]) or 'missing'}")
    hs = (run / "hub" / "summary.txt").read_text() if (run / "hub" / "summary.txt").exists() else ""
    rows_h = [l for l in hs.splitlines() if re.match(r"\S+\s+(PASS|FAIL|INFO) ", l)]
    gate("hub-mode", bool(rows_h) and not any(" FAIL " in l for l in rows_h)
         and sum(" PASS " in l for l in rows_h) == HUB_ROWS,
         f"{sum(' PASS ' in l for l in rows_h)}/{HUB_ROWS} PASS, {sum(' FAIL ' in l for l in rows_h)} FAIL (hub/summary.txt)"
         if rows_h else "missing hub/summary.txt")
    lines.extend("  " + l for l in rows_h)
elif MODE == "recorded":
    gate("app/hub", None, f"not part of mode {MODE} (dry runs carry them)")
print("\n".join(lines))
fails = [m.group(1) for m in (re.match(r"(\S+)\s+FAIL\s", l) for l in lines) if m]
print(f"RESULT {'PASS' if not fails else 'FAIL'} (mode {MODE}; {len(fails)} failed: {fails})")
sys.exit(2 if MODE not in MODES else 1 if fails else 0)
