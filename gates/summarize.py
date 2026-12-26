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
CAP_MB = 96   # the candidate's verified cap (0.1.0b2, #592 ruling): G-mem's ceiling is 75 % of it (72 MiB)
MODE = (run / "mode.txt").read_text().strip() if (run / "mode.txt").exists() else run.name.rsplit("-", 1)[-1]
MODES = ("dry", "recorded")
RECORDED_OUTAGE_S = 300   # plan §5.3 Recorded: the broker down for >= 5 min across the finish, replay x1
RECORDED_SPAN_S = 2 * 3600
# hubeval.py's PASS/FAIL rows, each exactly once and PASS (an unknown, missing or repeated id fails); the INFO rows
# are evidence only.
HUB_EXPECTED = (
    "admit-sensor", "admit-unbound",
    "fresh-asleep", "fresh-offline", "fresh-silent", "fresh-removed", "fresh-outage",
    "crash-before", "crash-after", "crash-disconnect", "crash-rebind", "crash-accepted", "crash-phonededupe",
    "crash-hubrestart",
    "accept-entry", "accept-savefirst", "accept-stalled", "accept-tapfirst-newpw", "accept-tapfirst-same",
    "accept-pushes",
    "mfa-entry", "mfa-stalledsend", "mfa-notlan", "mfa-savefirst", "mfa-tapfirst", "mfa-stalledverify",
    "mfa-wrongcode", "mfa-goodcode", "mfa-pushes", "mfa-sweep",
    "lock-overlap")
HUB_INFO = ("fresh-hubrestart", "crash-unit")
lines = []
if MODE not in MODES:
    lines.append(f"{'mode':<10} FAIL  unknown mode {MODE!r} (dry or recorded): no gate is judged")
try:  # the candidate's manifest must exist and carry the verified cap; no fallback
    _m = json.loads((run / "extra" / "bdh-app.json").read_text())
    MANIFEST_MB = _m.get("memory_mb") or (_m.get("manifest") or {}).get("memory_mb")
except (OSError, ValueError, TypeError, AttributeError):
    MANIFEST_MB = None
MEMORY_MB = CAP_MB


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
_cmem = (inspect.get("HostConfig") or {}).get("Memory")
gate("G-cap", MANIFEST_MB == CAP_MB and _cmem == CAP_MB * MB,
     f"manifest memory_mb {MANIFEST_MB if MANIFEST_MB is not None else 'missing'}, container HostConfig.Memory "
     f"{_cmem / MB if _cmem else 'missing'} MiB (both must be the verified cap {CAP_MB}; G-mem ceiling "
     f"{0.75 * CAP_MB:.0f} MiB)")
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


# Recorded mode is the plan's run only: replay x1 (the fake's own speed and the run's header agree) and a broker
# outage of >= 300 s with the replay's finish (0x2000=04) inside it. The window is outage.json's (run_gates.sh):
# from the stop confirmed by docker inspect (Running false) to the moment docker start is called, not from before
# the stop request to health back. A missing or unconfirmed outage.json fails.
params = json.loads((run / "params.json").read_text()) if (run / "params.json").exists() else {}
_hdr = re.search(r"mode (\w+) \(speed x([\d.]+), broker stop (\d+)s",
                 (run / "gate.log").read_text(errors="replace") if (run / "gate.log").exists() else "")
finish_ev = [e["at"] for e in stats.get("events") or [] if re.match(r"delta t=\S+ \S+ 0x2000=04\b", e["what"])]
try:
    ow = json.loads((run / "outage.json").read_text())
except (OSError, ValueError):
    ow = {}
w0, w1 = ow.get("stop_confirmed"), ow.get("start_called")
win_ok = (isinstance(w0, (int, float)) and isinstance(w1, (int, float)) and ow.get("running_after_stop") is False
          and w0 < w1)
outage = round(w1 - w0, 1) if win_ok else None
in_win = win_ok and len(finish_ev) == 1 and w0 <= finish_ev[0] <= w1
_speeds = {stats.get("speed"), float(_hdr.group(2)) if _hdr else None}
if "speed" in params:
    _speeds.add(params["speed"])
outage_detail = (f"replay speed fake {stats.get('speed')}, header {_hdr and _hdr.group(2)}, params {params.get('speed')}; "
                 f"outage.json {ow or 'missing'}: broker down {outage} s from the confirmed stop "
                 f"({hms(w0) if win_ok else '?'}) to the restart ({hms(w1) if win_ok else '?'}); finish (0x2000=04) "
                 f"at {finish_ev or 'none'}")
if MODE == "recorded":
    gate("G-outage", _speeds == {1.0} and outage is not None and outage >= RECORDED_OUTAGE_S and in_win,
         outage_detail + f" (needs x1, >= {RECORDED_OUTAGE_S} s, the finish inside the window)")
else:
    gate("G-outage", True if in_win else False, outage_detail + " (dry: the finish must fall inside the window)")
pushes = [(c, ok) for c, op, ok in entries if op == "alerts.push"]
# The lower bound is the hub's restart (outage.json start_called): the hub can only accept a push once it is
# running again. The gate log's "ok: hub back" is the harness's health poll, which can lag the hub's real
# recovery by seconds (the connector's retry may land first), so it is only required to exist. The audit
# timestamps have whole seconds, so start_called is floored. No outage.json, no lower bound: FAIL.
after_ok = [c for c, ok in pushes if ok and win_ok and at(c) >= int(w1)]
gate("G-finish", back is not None and win_ok and len(after_ok) == 1 and len(pushes) == 1,
     f"hub stopped {hms(stopped)}, restart called {hms(w1) if win_ok else 'unknown'}, back (health poll) "
     f"{hms(back)}; alerts.push entries {pushes or 'none'} (needs exactly one, allowed, at or after the restart, "
     f"and the hub seen back); app log: "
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
    seen = {}
    for l in rows_h:
        rid, verdict = l.split()[0], l.split()[1]
        seen.setdefault(rid, []).append(verdict)
    missing = [i for i in HUB_EXPECTED if i not in seen]
    dup = sorted(i for i, v in seen.items() if len(v) > 1)
    unknown = sorted(i for i in seen if i not in HUB_EXPECTED and i not in HUB_INFO)
    info_bad = sorted(i for i in HUB_INFO if i in seen and seen[i] != ["INFO"])
    not_pass = [i for i in HUB_EXPECTED if i in seen and seen[i] != ["PASS"]]
    gate("hub-mode", bool(rows_h) and not (missing or dup or unknown or info_bad or not_pass),
         (f"{sum(seen.get(i) == ['PASS'] for i in HUB_EXPECTED)}/{len(HUB_EXPECTED)} expected ids PASS once; "
          f"missing {missing or 'none'}, repeated {dup or 'none'}, unknown {unknown or 'none'}, not PASS "
          f"{not_pass or 'none'}, INFO rows not INFO {info_bad or 'none'} (hub/summary.txt)")
         if rows_h else "missing hub/summary.txt")
    lines.extend("  " + l for l in rows_h)
elif MODE == "recorded":
    gate("app/hub", None, f"not part of mode {MODE} (dry runs carry them)")
print("\n".join(lines))
fails = [m.group(1) for m in (re.match(r"(\S+)\s+FAIL\s", l) for l in lines) if m]
print(f"RESULT {'PASS' if not fails else 'FAIL'} (mode {MODE}; {len(fails)} failed: {fails})")
sys.exit(2 if MODE not in MODES else 1 if fails else 0)
