# §5.3 gate harness (builder.mi only)

Gate checks for the smarthq connector, run against a full local hub stack with a fake GE.
It covers memory and pids, read-only filesystem, start, egress, admission, spec, the finish
across a broker stop, and secrets in logs.

This directory is **not** part of the connector:
- `pyproject.toml` packages only `smarthq*` (`gates*` is excluded) and `MANIFEST.in` prunes it.
- So it isn't in the wheel, and therefore isn't in the catalog image, which is built from the wheel.

## How to run

On builder.mi, from a checkout of this repo:

```sh
# Dry run on a local candidate image (about 18 min): replay x4, broker stopped for 60 s across the finish.
MODE=dry CANDIDATE=smarthq-m4:candidate CAND_DIR=<release dir> bash gates/run_gates.sh

# Run on the catalog's digest D. Pulled by digest; the app container must run exactly that image.
bash gates/prep_release.sh 0.1.0b1 <catalog entry "base"> <dir>    # where gh is signed in
MODE=dry      CANDIDATE=ghcr.io/blackdiamondhub/<image>@sha256:<D> CAND_DIR=<dir> bash gates/run_gates.sh
MODE=recorded CANDIDATE=ghcr.io/blackdiamondhub/<image>@sha256:<D> CAND_DIR=<dir> bash gates/run_gates.sh
```

- `MODE=recorded` runs the replay x1, stops the broker for 300 s and lasts at least 2 h. The memory cap is
  decided from its `mem-band` line.
- Run it under `nohup`.
- The other knobs are listed at the top of `run_gates.sh`: `GATE_WORK`, `HUB_REF`, `SUP_REF`, `SDK_REF`
  and `TOOLS_IMAGE`.
- Output goes to `$GATE_WORK/gates/out/<UTC time>-<mode>/`:
  - `gate.log` and `summary.txt` (one PASS/FAIL/INFO line per gate);
  - `samples.csv` (cgroup memory and pids every 5 s);
  - `gspec.txt` (the spec diff), `supervisor-overlay.diff`, and the app, supervisor and gateway logs.
- The fake GE uses fixed test values only. No real account, password or token is involved.

## The supervisor overlay (gate-test image)

The app must trust the fake GE's test CA, and nothing else may change. `patch_supervisor.py` rebuilds
bdh-supervisor locally with this overlay as `bdh-supervisor:gate-test-<sha>`. The image is labelled
`org.blackdiamondhub.gate-test=local-only-never-push`:

```diff
 def app_container(cfg, plan, dns_isolated=False):
-    return isolate_dns(_app_container(cfg, plan), plan, dns_isolated)
+    return _gate_test_ca(plan, isolate_dns(_app_container(cfg, plan), plan, dns_isolated))
+
+
+GATE_TEST_CA_VOLUME = "bdh-gate-test-ca"
+
+
+def _gate_test_ca(plan, spec):
+    """GATE-TEST IMAGE ONLY (never published): the smarthq gate harness's fake-GE CA."""
+    import os
+
+    if plan.app_id != "smarthq" or os.environ.get("BDH_GATE_TEST_CA") != "1":
+        return spec
+    env = dict(spec["environment"], SSL_CERT_FILE="/gate-ca/c.pem")
+    mounts = list(spec["mounts"]) + [
+        {"type": "volume", "source": GATE_TEST_CA_VOLUME, "target": "/gate-ca", "read_only": True}]
+    return dict(spec, environment=env, mounts=mounts)
```

- The overlay applies only when the app is `smarthq` **and** `BDH_GATE_TEST_CA=1` is set. Only the
  harness sets that flag on the stack's supervisor.
- G-spec (`specdiff.py`) diffs the running app container against the real, unpatched template. It must
  show exactly `SSL_CERT_FILE` and the read-only `/gate-ca` mount, and the diff goes into the gate log.

**Never push the gate-test supervisor image** or the `smarthq-gates-tools` helper image anywhere: not
GHCR, not any other registry. They exist only on builder.mi.

## Files

| File | What |
|---|---|
| `run_gates.sh` | The run: sources, gate-test image, candidate check, fake GE, stack, phases 1-5, results |
| `prep_release.sh` | `CAND_DIR` for a released version (bdh-app.json, wheel, base.txt) |
| `patch_supervisor.py` | The overlay above |
| `patch_stack.py` | A gate copy of the hub's `tests/e2e/run_stack.sh`: registry port, supervisor env, secrets key, beta sort |
| `fakege_server.py` | Fake GE (accounts, api, websocket) replaying `smarthq/tests/fixtures/m0b_replay.json` |
| `mkcerts.py` | The fake GE's test CA and certificate |
| `admit.py` | Hub-side phases: credentials, admission, Listen, egress, audit |
| `specdiff.py` | G-spec |
| `summarize.py` | `summary.txt`, including the `mem-band` line |
| `tools.Dockerfile` | Helper image for the fake GE and certs |
