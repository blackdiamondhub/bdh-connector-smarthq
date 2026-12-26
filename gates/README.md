# §5.3 gate harness (builder.mi only)

Gate checks for the smarthq connector, run against a full local hub stack with a fake GE.
Everything runs on the exact image under test (by digest for D); nothing is imported from a checkout.

| Stage | Covers |
|---|---|
| main (`run_gates.sh`) | memory and pids, read-only filesystem, start, egress, admission, spec, the finish across a broker stop, secrets in logs |
| app mode (`app_mode.sh`) | the app-mode replay inside the candidate container |
| hub stage A | G-admit through the stack: an undeclared sensor value is rejected by the real broker; an event on an unbound machine sends no report and no push |
| hub stages B-C | §3.3 freshness matrix (asleep, list offline, running and silent, removed) and the vendor outage |
| hub stage D | §4.4 connector crash/handoff (before and after commit, broker down, disconnect, new binding); D3/D4 show the held pop-up row in `/data` before the disconnect |
| hub stage G | §4.4 the hub accepts and the connector dies before recording it: pop-up (in_flight = shown), phone deduped by the hub, phone across a hub restart (one duplicate) |
| hub stages E-F | §1.7.4 Accept and §1.8.6 MFA lifetimes, with MFA enabled in the fake GE: stalled Accept/Send/Verify, save-first, and tap-first races where the save provably overlaps the held tap (new password and same value) |

This directory is **not** part of the connector:
- `pyproject.toml` packages only `smarthq*` (`gates*` is excluded) and `MANIFEST.in` prunes it.
- So it isn't in the wheel, and therefore isn't in the catalog image, which is built from the wheel.

## How to run

On builder.mi, from a checkout of this repo:

```sh
# Dry run on a local candidate image: replay x4, broker stopped for 60 s across the finish.
MODE=dry CANDIDATE=smarthq-m4:candidate CAND_DIR=<release dir> bash gates/run_gates.sh

# Run on the catalog's digest D. Pulled by digest; the app container must run exactly that image.
bash gates/prep_release.sh 0.1.0b1 <catalog entry "base"> <dir>    # where gh is signed in
MODE=dry      CANDIDATE=ghcr.io/blackdiamondhub/<image>@sha256:<D> CAND_DIR=<dir> bash gates/run_gates.sh
MODE=recorded CANDIDATE=ghcr.io/blackdiamondhub/<image>@sha256:<D> CAND_DIR=<dir> bash gates/run_gates.sh
```

- `MODE` must be `dry` or `recorded`; anything else exits 2.
- `MODE=recorded` runs the replay x1, stops the broker for 300 s and lasts at least 2 h. The memory cap is
  decided from its `mem-band` line. It refuses to start (exit 2) without a `@sha256:` digest ref, or with
  `SPEED` other than 1, `BROKER_STOP_S` under 300 or `DURATION_S` under 7200.
- One run per host: `run_gates.sh` takes `flock` on `GATE_LOCK` (default `/tmp/bdh-smarthq-gates.lock`) before the
  preflight and holds it through cleanup. A second run exits 3 and touches nothing. A standalone
  `cleanup.sh` also needs the lock (exit 3 while a run holds it).
- `run_gates.sh` exits with `summarize.py`'s status: 0 only for `RESULT PASS`, 1 for any FAIL, 2 for a bad mode.
- A dry run takes about 2.5 h including app mode and the hub stage. `APP_MODE=0` / `HUB_STAGE=0` skip them;
  `KEEP_STACK=1` leaves the stack up for debugging.
- `summarize.py <run dir>` can be re-run on any run's artifacts.
- Run it under `nohup`.
- The other knobs are listed at the top of `run_gates.sh`: `GATE_WORK`, `HUB_REF`, `SUP_REF`, `SDK_REF`
  and `TOOLS_IMAGE`.
- Output goes to `$GATE_WORK/gates/out/<UTC time>-<mode>/`:
  - `gate.log` and `summary.txt` (one PASS/FAIL/INFO line per gate, then `RESULT`);
  - `samples.csv` (cgroup memory and pids every 5 s);
  - `hub/steps.txt` and `hub/summary.txt` (the hub stage's raw steps and its rows);
  - `gspec.txt` (the spec diff), `supervisor-overlay.diff`, and the app, supervisor and gateway logs.
- The fake GE uses fixed test values only. No real account, password or token is involved.

## Hub-stage notes

- **Phone pushes are counted at a sink, not in the audit.** At the start of the hub stage the hub's
  `ntfy_server` points at the fake GE's `/ntfy` route, with a test topic in the vault. Without a topic the
  hub answers `no_topic`, the connector's outbox retries, and each `notify.phone` audit row counts an
  attempt, not a push. The sink records title, priority, whether a click URL was set, and the body; the
  topic is not kept.
- **Revoking the token (F0) is done by restart, not by wiping the store.** The app is stopped, the fake GE
  queues one refresh 400, and the app starts again. Wiping the store makes a new salt, which changes the
  credential MAC and the vault record name, so the connector would do a first sign-in (no push by design).
- **The password budget.** The plan allows 3 password sign-ins per hub per rolling 24 h. E uses all three
  (install, then X at E1 and Y at E3), so E4's tap-first save is a same-value save. F0, with the app stopped,
  moves the stored password debits back a day (`age_passwords`) to stand in for the next day. F uses three
  (the revoked token, X at F4, F5's own Send), so F5's new password W is held by the daily limit; F5 ages the
  debits again and W then signs in by itself.
- **Held races (E3, E4, F5).** `held_race` pauses the app, starts the tap with a hook that writes a file
  when the hub calls the app (install row locked, request in flight), and loads the Settings form. Only when
  both are ready does the save POST start; the harness then sees it waiting on the row lock in
  `pg_stat_activity` and releases the app. `hubeval` checks the order hold < go <= save POST < tap returned <
  save returned.
- **Stalled worker (E2, F2, F6).** D has no stall hook, so the whole app container is paused past the hub's
  timeout; `secrets_set` stalls and spoken delivery are proven in app mode (ruling on #592).
- **Network faults (D3/D4, G).** `net.Dockerfile` builds a local iptables helper that joins the app's network
  namespace: `broker_block` resets every connection to the broker (the hub never sees it); `lose_reply <op>`
  lets the request through and drops the broker's reply. The rules die with the app's namespace.
- Sign-in pushes are told apart from the hub's own pushes (an appliance with no fresh readings) by their title.
- The running-and-silent row (§3.3) is bounded at the moment the silence is lifted (`B.unsilence`).

## Ownership and cleanup

- Each run has a `RUN_ID` (`gate-<UTC time>-<random>`, in `run_id.txt`). Every container, network and
  volume it creates carries the label `org.blackdiamondhub.gate-run=<RUN_ID>`.
- The stack uses fixed names, so before starting, the run refuses (exit 3) if any of its names or ports
  are already in use, and lists them. It never removes anything it didn't create.
- At exit, `gates/cleanup.sh <RUN_ID>` removes only resources with that label. It stops the catalog HTTP
  server only if that process is an `http.server` whose working directory is the run's own catalog dir.
  There is no blanket `bdh.managed=1` or name-pattern removal.

## Fail closed

`summary.txt` ends with `RESULT PASS|FAIL`. Missing evidence is FAIL, not skipped:
- `recorded-on-D`: recorded mode needs a digest ref and a memory sample span of at least 2 h.
- G-spec: both the start and the end spec checks must PASS.
- G-finish: exactly one `alerts.push` in the audit, allowed, created after the hub is back. A denial, a
  duplicate or an early push fails.
- G-egress: every report row is an allowlisted GE host on 443, the gateway log runs from boot, and it
  has no refused CONNECT and no attempt at the foreign callback host.
- audit and app log: missing or empty fails.
- G-outage (recorded): the replay speed is 1.0 in the fake's stats, the gate log and `params.json`; the broker
  outage observed in the log is at least 300 s; and the finish falls inside it.
- An unknown mode is a FAIL line and exit 2.
- Dry mode also needs app mode (rc 0) and the hub stage (all 30 rows PASS).
- `selftest.py --dry <run> --recorded <run>` mutates copies of real runs (one broken piece of evidence each,
  including a FAIL end spec, x4 replay or a 60 s stop in recorded mode, and a bad mode) and checks both the
  summary line and a non-zero exit; it also checks the run_gates/cleanup refusals (exit 2/3, no run dir).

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
  show exactly `SSL_CERT_FILE` and the read-only `/gate-ca` mount, plus the run label below, and the
  diff goes into the gate log.
- Second overlay, run ownership: with `BDH_GATE_RUN_ID` set (only by `run_gates.sh`), the supervisor's
  docker-py `create_container`, `create_network` and `create_volume` calls add the label
  `org.blackdiamondhub.gate-run=<RUN_ID>`. It works at the API layer, so templates, specs and spec stamps
  are unchanged. The full source is in `patch_supervisor.py`, and each run saves its applied diff as
  `supervisor-overlay.diff`.

**Never push the gate-test supervisor image** or the `smarthq-gates-tools` / `smarthq-gates-net` helper images anywhere: not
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
| `app_mode.sh` | The app-mode replay inside the candidate container |
| `hub_stage.sh`, `hubmode.py` | Hub stages A-G (raw steps in `hub/steps.txt`) |
| `hubeval.py` | Turns `hub/steps.txt` into PASS/FAIL rows (`hub/summary.txt`) |
| `cleanup.sh` | Label-scoped cleanup of one run |
| `selftest.py` | Mutation tests of the summarizer's verdicts and exit codes, and the refusals |
| `net.Dockerfile` | Local iptables helper for the network faults (never pushed) |
| `specdiff.py` | G-spec |
| `summarize.py` | `summary.txt`, including the `mem-band` line and the final `RESULT` |
| `tools.Dockerfile` | Helper image for the fake GE and certs |
