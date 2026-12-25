"""G-spec: the smarthq container spec vs the real template (run inside the gate-test supervisor container:
``docker exec -i bdh-e2e-supervisor python - < specdiff.py``).

Renders, for the installed smarthq plan from /state/apps.json:
- the REAL template (templates_upstream, the untouched bdh-supervisor code) and
- the gate-test template (templates, with the overlay),
diffs them, and checks the running container is exactly the gate-test spec (its bdh.spec stamp) and that its
env names and mounts differ from the real template only by SSL_CERT_FILE and the /gate-ca mount.
Prints names, paths and mount targets only: never an environment value except SSL_CERT_FILE's path.
Exit 0 = pass."""
import json
import os
import sys

import docker

from bdh_supervisor import templates as T
from bdh_supervisor import templates_upstream as U
from bdh_supervisor.config import Config
from bdh_supervisor.manager import Manager

APP = "smarthq"
ALLOWED = {("environment", "SSL_CERT_FILE"), ("mounts", "/gate-ca")}


def flat(spec):
    out = {}
    for k, v in spec.items():
        if k == "environment":
            for ek, ev in v.items():
                out[("environment", ek)] = ev
        elif k == "mounts":
            for m in v:
                out[("mounts", m["target"])] = json.dumps(m, sort_keys=True)
        elif k == "host_config":
            for hk, hv in v.items():
                out[("host_config", hk)] = json.dumps(hv, sort_keys=True, default=str)
        else:
            out[(k, "")] = json.dumps(v, sort_keys=True, default=str)
    return out


def show(key, val):
    if key == ("environment", "SSL_CERT_FILE") or key[0] == "mounts":
        return val
    return "<value not shown>" if key[0] == "environment" else val


cfg = Config.from_env()
rec = json.load(open(os.path.join(cfg.state_dir, "apps.json")))["apps"][APP]
plan = Manager.plan(None, rec)
c = docker.from_env().containers.get(T.container_name(APP))
attrs = c.attrs
isolated = (attrs["HostConfig"].get("Dns") or []) == list(T.DNS_ISOLATED_SERVERS)
real = U.app_container(cfg, plan, isolated)
gate = T.app_container(cfg, plan, isolated)
ok = True

print(f"== G-spec  app={APP} image={plan.image.split('@')[-1][:19]} network={plan.network} "
      f"memory_mb={plan.memory_mb} dns_isolated={isolated} BDH_GATE_TEST_CA={os.environ.get('BDH_GATE_TEST_CA')}")
print("-- template diff: real (bdh-supervisor templates.py) -> gate-test overlay")
fr, fg = flat(real), flat(gate)
diff = sorted(set(fr) ^ set(fg) | {k for k in set(fr) & set(fg) if fr[k] != fg[k]})
for k in diff:
    print(f"   {'+' if k not in fr else '-' if k not in fg else '~'} {k[0]}.{k[1]}: "
          f"{show(k, fg.get(k, fr.get(k)))}")
if set(diff) != ALLOWED:
    ok = False
    print(f"   FAIL: expected exactly {sorted(ALLOWED)}")

stamp = (attrs["Config"].get("Labels") or {}).get(T.SPEC_LABEL)
stamps = {T.spec_hash(gate), T.spec_hash(T.without_image_digest(gate))}
real_stamps = {U.spec_hash(real), U.spec_hash(U.without_image_digest(real))}
print(f"-- running container stamp {stamp[:12] if stamp else None}: "
      f"{'= gate-test spec' if stamp in stamps else 'NOT the gate-test spec'}"
      f"{' (= real spec: overlay NOT applied)' if stamp in real_stamps else ''}")
ok &= stamp in stamps

env_names = {e.split("=", 1)[0] for e in attrs["Config"]["Env"] or ()}
image_env = {e.split("=", 1)[0] for e in (docker.from_env().images.get(attrs["Image"]).attrs["Config"]["Env"] or ())}
extra_env = sorted(env_names - set(real["environment"]) - image_env)
missing_env = sorted(set(real["environment"]) - env_names)
mounts = {m["Destination"]: (m.get("Type"), m.get("Name") or m.get("Source"), not m.get("RW", True))
          for m in attrs["Mounts"]}
real_mounts = {m["target"] for m in real["mounts"]} | set((attrs["HostConfig"].get("Tmpfs") or {}))
extra_mounts = sorted(set(mounts) - real_mounts)
print(f"-- docker inspect vs real template: extra env {extra_env}, missing env {missing_env}, "
      f"extra mounts {[(d, *mounts[d]) for d in extra_mounts]}")
ok &= extra_env == ["SSL_CERT_FILE"] and not missing_env and extra_mounts == ["/gate-ca"]
ok &= mounts.get("/gate-ca") == ("volume", T.GATE_TEST_CA_VOLUME, True)
labels = attrs["Config"].get("Labels") or {}
image_labels = docker.from_env().images.get(attrs["Image"]).attrs["Config"].get("Labels") or {}
extra_labels = sorted(set(labels) - set(real.get("labels") or {}) - {T.SPEC_LABEL} - set(image_labels))
print(f"-- labels: extra vs the real template {extra_labels} (run {labels.get(T.GATE_RUN_LABEL)})")
ok &= extra_labels == [T.GATE_RUN_LABEL] and labels.get(T.GATE_RUN_LABEL) == os.environ.get("BDH_GATE_RUN_ID")
hc = attrs["HostConfig"]
print(f"-- hardening as run: user={attrs['Config']['User']} read_only={hc.get('ReadonlyRootfs')} "
      f"mem={hc.get('Memory') // 2**20}MB memswap={hc.get('MemorySwap') // 2**20}MB pids={hc.get('PidsLimit')} "
      f"cpus={(hc.get('NanoCpus') or 0) / 1e9} cap_drop={hc.get('CapDrop')} sec={hc.get('SecurityOpt')} "
      f"tmpfs={sorted((hc.get('Tmpfs') or {}))} dns={hc.get('Dns')} network={hc.get('NetworkMode')}")
print("G-spec:", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
