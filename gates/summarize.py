"""Gate summary from a run_gates.sh run dir. Prints one line per gate with PASS/FAIL/INFO and the numbers."""
import csv
import json
import pathlib
import re
import statistics
import sys

run = pathlib.Path(sys.argv[1])
MB = 2 ** 20
MEMORY_MB = 128
try:  # the manifest's limit when the run dir has it
    _m = json.loads((run / "extra" / "bdh-app.json").read_text())
    MEMORY_MB = int(_m.get("memory_mb") or (_m.get("manifest") or {}).get("memory_mb") or MEMORY_MB)
except (OSError, ValueError, TypeError):
    pass
lines = []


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
else:
    gate("G-mem", False, "no samples")
    gate("G-pids", False, "no samples")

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
eg = phase("egress") or {}
erows = eg.get("rows") or []
gate("G-egress", bool(eg.get("pass")) and not evil and s.get("ws_redirects_sent", 0) >= 1,
     f"report rows {[(r[0], r[1], r[3], r[4], r[5]) for r in erows]}; gateway reports {eg.get('reports')}; "
     f"evil.example reached {sum(evil.values())}x; password POSTs in the run {s.get('password_posts')} (1 refused at the foreign callback); "
     f"ws 3xx sent {s.get('ws_redirects_sent', 0)}")

adm = phase("admit") or {}
gate("G-admit", bool(adm.get("pass")), json.dumps({k: adm.get(k) for k in (
    "appliances", "proposals_left", "reports_accepted", "unknown_sensor", "controls", "execute_hook",
    "values_on_other_machines")}, default=str))
fnd = phase("found") or {}
lst = phase("listen") or {}
gate("discover", len(fnd.get("proposals") or []) == 3, f"{fnd.get('proposals')}")
gate("listen", bool(lst.get("ok")), f"{lst}")

spec = (run / "gspec.txt").read_text() if (run / "gspec.txt").exists() else ""
gate("G-spec", "G-spec: PASS" in spec, "diff vs the real template: see gspec.txt (SSL_CERT_FILE + /gate-ca only)")

gate("recorded", s.get("refresh_grants", 0) >= 1 and s.get("ws_connections", 0) >= 3
     and s.get("deltas_published", 0) == 9,
     f"refresh grants {s.get('refresh_grants', 0)}, code grants {s.get('code_grants', 0)}, ws connections "
     f"{s.get('ws_connections', 0)}, snapshots {s.get('snapshot_requests', 0)}, deltas {s.get('deltas_published', 0)}, "
     f"drops {s.get('drops', 0)}, pings {s.get('pings', 0)}, refused api {s.get('refused_api', 0)}, "
     f"final 0x2000 {stats.get('state_2000')}")
aud = phase("audit") or {}
ops = {}
for _, op, ok in aud.get("entries") or ():
    ops[f"{op}:{'ok' if ok else 'denied'}"] = ops.get(f"{op}:{'ok' if ok else 'denied'}", 0) + 1
gate("audit", None, f"smarthq audit ops {ops}")
# Plan §5.3 Recorded: the broker is stopped while a finish is queued; the finish must still reach the hub
# (the pop-up, alerts.push) once the broker is back. Speech is off here (no speakers in the stack), phone
# "done" is off by default, so the pop-up is the finish's only delivery.
alerts_ops = {k: v for k, v in ops.items() if k.startswith("alerts")}
gate("G-finish", bool(alerts_ops), f"finish delivered across the broker stop: alerts ops {alerts_ops or 'none'}; "
     f"app log: {[l for l in app_log.splitlines() if 'queue entry' in l or 'finish' in l][:4]}")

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
gate("app-log", None, f"{len(app_log.splitlines())} lines, {tracebacks} tracebacks")
print("\n".join(lines))
