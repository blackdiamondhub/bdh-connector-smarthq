#!/usr/bin/env bash
# §5.3 gate harness for the smarthq connector (plan v16.4), builder.mi only. See gates/README.md.
#
#   MODE=dry      bash gates/run_gates.sh     # short: replay x4, broker stop 60 s
#   MODE=recorded bash gates/run_gates.sh     # the real run on digest D: replay x1, broker stop 300 s, >= 2 h
#
# CANDIDATE   the image under test: a local tag (default smarthq-m4:candidate) or a catalog digest
#             ref ghcr.io/blackdiamondhub/...@sha256:<D>, which is pulled and checked against its digest
# CAND_DIR    its release dir: bdh-app.json, the wheel, base.txt (gates/prep_release.sh makes one for D)
# GATE_WORK   work dir for the hub/supervisor/sdk clones and out/ (default ~/smarthq-gates)
# SRC         this checkout (patches, the stack copy); the fake GE imports the candidate image's own package
# KEEP_STACK  1: leave the run's stack up at exit (remove it later with gates/cleanup.sh <RUN_ID>)
# APP_MODE    0: skip app_mode.sh (app-mode replay on the candidate, after the main stage)
# HUB_STAGE   0: skip hub_stage.sh (hub-mode stages A-F on the candidate, after app mode)
# Every resource the run creates carries org.blackdiamondhub.gate-run=<RUN_ID>; only those are removed.
# SUP_REF     bdh-supervisor ref for the gate-test image (default origin/main)
# HUB_REF     BlackDiamondHub ref for the stack (default origin/main)
# SDK_REF     bdh-sdk ref for the stack's e2e apps (default: leave the clone where it is; v0 when cloned)
# TOOLS_IMAGE python image for the fake GE and certs (default smarthq-gates-tools:local, built from
#             gates/tools.Dockerfile when missing)
#
# Stack = the hub's own tests/e2e/run_stack.sh (copy with 3 changes, patch_stack.py) with the supervisor
# image bdh-supervisor:gate-test-<sha> (patch_supervisor.py; local only, never pushed). Fake GE on its own
# network with a global-looking subnet and the GE host names as aliases; the gateway joins it, so the app
# reaches "GE" only through the real CONNECT proxy. No real account, no token: the fake's fixed test values.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
m4=${GATE_WORK:-$HOME/smarthq-gates}
mkdir -p "$m4"
m4=$(cd "$m4" && pwd)
SRC=$(cd "${SRC:-$here/..}" && pwd)
MODE=${MODE:-dry}
# run_stack.sh deletes bdh-app-<id>:candidate after loading it, so the harness keeps its own tag.
CANDIDATE=${CANDIDATE:-smarthq-m4:candidate}
CAND_DIR=${CAND_DIR:-$m4/cand/release}
TOOLS_IMAGE=${TOOLS_IMAGE:-smarthq-gates-tools:local}
case "$CANDIDATE" in *@sha256:*) CAND_DIGEST=${CANDIDATE##*@} ;; *) CAND_DIGEST= ;; esac
SUP_REF=${SUP_REF:-origin/main}
HUB_REF=${HUB_REF:-origin/main}
case "$MODE" in
    dry|recorded) ;;
    *) echo "unknown MODE=$MODE (dry or recorded); nothing was started" >&2; exit 2 ;;
esac
if [ "$MODE" = recorded ] && [ -z "$CAND_DIGEST" ]; then
    echo "MODE=recorded needs CANDIDATE=<repo>@sha256:<digest> (the catalog's exact bytes), not $CANDIDATE" >&2
    exit 2
fi
if [ "$MODE" = recorded ]; then
    SPEED=${SPEED:-1}; BROKER_STOP_S=${BROKER_STOP_S:-300}; DURATION_S=${DURATION_S:-7500}; EXPIRES_S=${EXPIRES_S:-1500}
    # The recorded run is the plan's: real-time replay, a broker outage of at least 300 s across the finish.
    if [ "$SPEED" != 1 ] || [ "$BROKER_STOP_S" -lt 300 ] || [ "$DURATION_S" -lt 7200 ]; then
        echo "MODE=recorded needs SPEED=1, BROKER_STOP_S>=300 and DURATION_S>=7200 (got $SPEED, $BROKER_STOP_S, $DURATION_S)" >&2
        exit 2
    fi
else
    SPEED=${SPEED:-4}; BROKER_STOP_S=${BROKER_STOP_S:-60}; DURATION_S=${DURATION_S:-0}; EXPIRES_S=${EXPIRES_S:-420}
fi
# One run per host, from before the preflight until after cleanup: fd 9 holds the lock for this shell's whole
# life (the EXIT trap included); children that outlive a step (the stack's catalog server) get it closed. The stack
# uses fixed names, so the lock path is fixed too: a different GATE_LOCK would let two runs share the names.
LOCK=/tmp/bdh-smarthq-gates.lock
if [ -n "${GATE_LOCK:-}" ] && [ "$GATE_LOCK" != "$LOCK" ]; then
    echo "REFUSING: GATE_LOCK=$GATE_LOCK; the lock is always $LOCK (fixed-name stack); nothing was started" >&2
    exit 2
fi
exec 9>"$LOCK"
if ! flock -n 9; then
    echo "REFUSING: another gate run holds $LOCK (pid $(cat "$LOCK.pid" 2>/dev/null || echo ?)); nothing was started or removed" >&2
    exit 3
fi
echo $$ > "$LOCK.pid"
GE_NET=bdh-gate-ge GE_SUBNET=11.213.79.0/24 GE_IP=11.213.79.10 CTL=http://127.0.0.1:18080
CA_VOL=bdh-gate-test-ca APP=smarthq APPC=bdh-app-smarthq
RUN_ID=gate-$(date +%Y%m%d%H%M%S)-$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')
RUN_LABEL=org.blackdiamondhub.gate-run
export GATE_RUN_ID=$RUN_ID
run=$m4/gates/out/$(date +%Y%m%d-%H%M%S)-$MODE
mkdir -p "$run"
exec > >(tee "$run/gate.log") 2>&1
t0=$(date +%s)
echo "$t0" > "$run/t0.txt"
echo "$MODE" > "$run/mode.txt"
python3 -c "import json,sys; print(json.dumps(dict(mode=sys.argv[1], speed=float(sys.argv[2]), broker_stop_s=int(sys.argv[3]), duration_s=int(sys.argv[4]), candidate=sys.argv[5])))" \
    "$MODE" "$SPEED" "$BROKER_STOP_S" "$DURATION_S" "$CANDIDATE" > "$run/params.json"
ts() { echo "[$(TZ=America/Los_Angeles date +%H:%M:%S) +$(( $(date +%s) - t0 ))s] $*"; }
ctl() { curl -fsS -X "${2:-POST}" "$CTL$1"; echo; }
stat() { curl -fsS "$CTL/stats" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d$1)"; }
hub_py() {  # <phase>
    { echo "PHASE=\"$1\""; cat "$here/admit.py"; } | docker exec -i bdh-e2e-hub /app/.venv/bin/python manage.py shell 2>&1 \
        | grep '^GATE ' | tee -a "$run/hub_phases.txt"
}
waitfor() {  # <secs> <what> <cmd...>
    local end=$(( $(date +%s) + $1 )) what=$2; shift 2
    until "$@" >/dev/null 2>&1; do
        [ "$(date +%s)" -lt "$end" ] || { ts "TIMEOUT waiting for $what"; return 1; }
        sleep 2
    done
    ts "ok: $what"
}

ts "== §5.3 gates, mode $MODE (speed x$SPEED, broker stop ${BROKER_STOP_S}s, duration ${DURATION_S}s, token expiry ${EXPIRES_S}s)"

ts "== run id $RUN_ID (label $RUN_LABEL on everything this run creates; only that is removed at the end)"
echo "$RUN_ID" > "$run/run_id.txt"
# The stack uses fixed names, so a second stack can't coexist. Refuse rather than remove anything we didn't create.
busy=$( { docker ps -a --format '{{.Names}}' | grep -E '^(bdh-e2e-|bdh-app-|bdh-gateway|bdh-gate-ge$)';
          docker network ls --format '{{.Name}}' | grep -E "^($GE_NET|bdh-egress)\$";
          docker volume ls --format '{{.Name}}' | grep -E "^(bdh-e2e-|bdh-app-|$CA_VOL\$)";
          ss -Hltn | awk '{print $4}' | grep -E ':(8765|18080|8000)$' | sed 's/^/port in use /'; } || true)
if [ -n "$busy" ]; then
    ts "REFUSING: these names are in use (another run or session); nothing was removed:"
    echo "$busy" | sed 's/^/   /'
    ts "if they are an earlier gate run's, remove that run with gates/cleanup.sh <its run id> (docker inspect -f '{{index .Config.Labels \"$RUN_LABEL\"}}' <name>)"
    exit 3
fi
catalog_pid=$m4/hub/tests/e2e/.work/catalog.pid
cleanup() {
    local rc=$?
    for p in ${sampler:-} ${hsampler:-}; do kill "$p" 2>/dev/null || true; done
    if [ "${KEEP_STACK:-0}" = 1 ]; then
        ts "KEEP_STACK=1: leaving run $RUN_ID up; remove it with gates/cleanup.sh $RUN_ID"
    else
        # fd 9 stays open: cleanup.sh re-locks the lock this run actually holds (same open file) instead of
        # trusting a flag
        bash "$here/cleanup.sh" "$RUN_ID" "$catalog_pid" 2>&1 | sed 's/^/   cleanup: /' || true
    fi
    rm -f "$LOCK.pid"
    exit $rc
}
trap cleanup EXIT

ts "== sources"
[ -d "$m4/hub/.git" ] || git clone -q https://github.com/blackdiamondhub/BlackDiamondHub "$m4/hub"
git -C "$m4/hub" fetch -q origin && git -C "$m4/hub" checkout -q --detach "$HUB_REF" && git -C "$m4/hub" clean -qfdx tests/e2e
hub_sha=$(git -C "$m4/hub" rev-parse --short HEAD)
[ -d "$m4/sup/.git" ] || git clone -q https://github.com/blackdiamondhub/bdh-supervisor "$m4/sup"
git -C "$m4/sup" fetch -q origin && git -C "$m4/sup" checkout -q --detach "$SUP_REF" && git -C "$m4/sup" checkout -q -- . && git -C "$m4/sup" clean -qfd
sup_sha=$(git -C "$m4/sup" rev-parse --short HEAD)
[ -d "$m4/sdk/.git" ] || { git clone -q https://github.com/blackdiamondhub/bdh-sdk "$m4/sdk"; SDK_REF=${SDK_REF:-v0}; }
[ -z "${SDK_REF:-}" ] || { git -C "$m4/sdk" fetch -q --tags origin && git -C "$m4/sdk" checkout -q --detach "$SDK_REF"; }
ts "hub $hub_sha, supervisor $sup_sha, sdk $(git -C "$m4/sdk" describe --tags 2>/dev/null), connector src $(git -C "$SRC" rev-parse --short HEAD 2>/dev/null)"
docker image inspect "$TOOLS_IMAGE" >/dev/null 2>&1 \
    || docker build -q -t "$TOOLS_IMAGE" -f "$here/tools.Dockerfile" "$here" >/dev/null

ts "== gate-test supervisor image (local only, never pushed)"
python3 "$here/patch_supervisor.py" "$m4/sup"
git -C "$m4/sup" --no-pager diff --stat
git -C "$m4/sup" --no-pager diff > "$run/supervisor-overlay.diff"
sup_image=bdh-supervisor:gate-test-$sup_sha
docker build -q -f "$m4/sup/supervisor/Dockerfile" -t "$sup_image" \
    --label org.blackdiamondhub.gate-test=local-only-never-push "$m4/sup" >/dev/null
ts "$sup_image $(docker image inspect -f '{{.Id}}' "$sup_image" | cut -c1-19); RepoDigests: $(docker image inspect -f '{{.RepoDigests}}' "$sup_image")"

ts "== candidate"
if [ -n "$CAND_DIGEST" ]; then
    # A catalog digest: pull it (by digest, so the bytes are D's) and check the local copy carries D.
    docker pull -q "$CANDIDATE" >/dev/null
    docker image inspect -f '{{range .RepoDigests}}{{println .}}{{end}}' "$CANDIDATE" | grep -qx "${CANDIDATE}" \
        || { ts "pulled image does not carry $CANDIDATE"; exit 1; }
fi
cand_id=$(docker image inspect -f '{{.Id}}' "$CANDIDATE")
ts "candidate $CANDIDATE = $cand_id; RepoDigests: $(docker image inspect -f '{{.RepoDigests}}' "$CANDIDATE")"
echo "$CANDIDATE $cand_id" > "$run/candidate.txt"
extra=$run/extra
mkdir -p "$extra"
cp "$CAND_DIR/bdh-app.json" "$CAND_DIR"/*.whl "$CAND_DIR/base.txt" "$extra/"
# The release dir must describe this image: same app version inside the image as in the manifest.
want=$(python3 -c "import json; print(json.load(open('$extra/bdh-app.json'))['version'])")
have=$(docker run --rm --entrypoint python "$CANDIDATE" -c \
    "import importlib.metadata as m; print(m.version('bdh-connector-smarthq'))" 2>/dev/null || echo "?")
ts "release dir version $want, image version $have, base $(cat "$extra/base.txt")"
[ "$want" = "$have" ] || { ts "CAND_DIR ($want) does not match the image ($have)"; exit 1; }
docker tag "$CANDIDATE" bdh-app-smarthq:candidate
docker save -o "$extra/image.tar" bdh-app-smarthq:candidate
echo "SmartHQ" > "$extra/name.txt"
python3 -c "import json; m=json.load(open('$extra/bdh-app.json')); print('manifest', m['id'], m['version'], 'memory_mb', m.get('memory_mb', (m.get('manifest') or {}).get('memory_mb')))" || true

ts "== fake GE (certs, CA volume, network $GE_NET $GE_SUBNET)"
rm -rf "$run/certs" && mkdir -p "$run/certs"
docker run --rm -u "$(id -u):$(id -g)" -v "$here:/g:ro" -v "$run/certs:/c" "$TOOLS_IMAGE" python /g/mkcerts.py /c
docker volume create --label "$RUN_LABEL=$RUN_ID" "$CA_VOL" >/dev/null
docker run --rm --label "$RUN_LABEL=$RUN_ID" -v "$CA_VOL:/ca" -v "$run/certs:/c:ro" alpine sh -c 'cp /c/c.pem /ca/c.pem && chmod 644 /ca/c.pem && chmod 755 /ca'
docker network create --label "$RUN_LABEL=$RUN_ID" --subnet "$GE_SUBNET" "$GE_NET" >/dev/null
# The fake GE imports the candidate's own smarthq package (its fakege and replay fixture), copied out of the
# image under test, never a checkout.
pkg=$run/pkg
rm -rf "$pkg" && mkdir -p "$pkg"
site=$(docker run --rm --network none --label "$RUN_LABEL=$RUN_ID" --entrypoint python "$CANDIDATE" -c \
    "import os, smarthq; print(os.path.dirname(os.path.dirname(smarthq.__file__)))")
cid=$(docker create --label "$RUN_LABEL=$RUN_ID" "$CANDIDATE")
docker cp -q "$cid:$site/smarthq" "$pkg/smarthq"
docker rm "$cid" >/dev/null
ts "fake GE package from the candidate: $site/smarthq (replay sha256 $(sha256sum "$pkg/smarthq/tests/fixtures/m0b_replay.json" | cut -c1-16))"
docker run -d --name bdh-gate-ge --label "$RUN_LABEL=$RUN_ID" --network "$GE_NET" --ip "$GE_IP" \
    --network-alias accounts.brillion.geappliances.com --network-alias api.brillion.geappliances.com \
    --network-alias ws-us-west-2.brillion.geappliances.com --network-alias evil.example \
    -p 127.0.0.1:18080:8080 -e PYTHONPATH=/w -v "$pkg:/w:ro" -v "$here:/g:ro" -v "$run/certs:/c:ro" \
    "$TOOLS_IMAGE" python /g/fakege_server.py --replay /w/smarthq/tests/fixtures/m0b_replay.json \
    --cert /c/c.pem --key /c/k.pem --speed "$SPEED" >/dev/null
waitfor 30 "fake GE control" curl -fs "$CTL/stats"
ctl "/expires?s=$EXPIRES_S"

ts "== stack (hub $hub_sha + $sup_image + candidate), via the hub's run_stack.sh"
python3 "$here/patch_stack.py" "$m4/hub"
install_start=$(date +%s)
( cd "$m4/hub" && BDH_SDK="$m4/sdk" SUPERVISOR_IMAGE="$sup_image" EXTRA_APP_DIR="$extra" \
    GATE_SUPERVISOR_ENV="-e BDH_GATE_TEST_CA=1 -e BDH_GATE_RUN_ID=$RUN_ID" bash tests/e2e/run_stack_gate.sh 9>&- ) > "$run/stack.log" 2>&1 \
    || { tail -40 "$run/stack.log"; ts "STACK FAILED"; exit 1; }
grep -E "^(smarthq|e2e_probe) |installed|on port|auto-update on" "$run/stack.log" | sed 's/^/   /'
started=$(docker inspect -f '{{.State.StartedAt}}' "$APPC")
app_image=$(docker inspect -f '{{.Image}}' "$APPC")
ts "app container image $app_image ($( [ "$app_image" = "$cand_id" ] && echo "= the candidate" || echo "NOT the candidate $cand_id"))"
[ "$app_image" = "$cand_id" ] || exit 1
created=$(docker inspect -f '{{.Created}}' "$APPC")
ts "app container created $created started $started (health: the supervisor's own start gate, BDH start_timeout)"
echo "container created $created, started $started; install step $(( $(date +%s) - install_start ))s incl. the whole stack" > "$run/gstart.txt"
docker logs bdh-e2e-supervisor 2>&1 | grep -i smarthq | grep -iE "start|health|ready|install" | tail -8 | sed 's/^/   sup: /'

ts "== gateway joins the fake GE network"
gw=$(docker ps --format '{{.Names}}' --filter name='^bdh-gateway$' | head -1)
[ -n "$gw" ] || { ts "no bdh-gateway container"; docker ps; exit 1; }
docker network connect "$GE_NET" "$gw"
docker exec "$gw" python -c "import socket; print('   gateway resolves', {h: socket.gethostbyname(h) for h in ['accounts.brillion.geappliances.com','api.brillion.geappliances.com','ws-us-west-2.brillion.geappliances.com']})"

ts "== G-spec (app container vs the real template)"
docker exec -i bdh-e2e-supervisor python - < "$here/specdiff.py" | tee "$run/gspec.txt" || true

ts "== sampler (cgroup memory/pids every 5 s)"
(
    echo "epoch,container,mem_current,mem_peak,pids_current,pids_peak,oom_kill"
    while true; do
        id=$(docker inspect -f '{{.Id}}' "$APPC" 2>/dev/null) || { sleep 5; continue; }
        cg=/sys/fs/cgroup/system.slice/docker-$id.scope
        [ -d "$cg" ] && echo "$(date +%s),${id:0:12},$(cat $cg/memory.current),$(cat $cg/memory.peak),$(cat $cg/pids.current),$(cat $cg/pids.peak),$(awk '/oom_kill /{print $2}' $cg/memory.events)"
        sleep 5
    done
) > "$run/samples.csv" &
sampler=$!

ts "== phase 1: foreign OAuth redirect (GE's callback points at evil.example)"
ctl "/callback?mode=foreign"
{ echo 'PHASE="creds"'; sed 's/stefan.real@example.com/gate.first@example.com/' "$here/admit.py"; } \
    | docker exec -i bdh-e2e-hub /app/.venv/bin/python manage.py shell 2>&1 | grep '^GATE ' | tee -a "$run/hub_phases.txt"
waitfor 90 "first password POST" sh -c "[ \$(curl -fs $CTL/stats | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"stats\"].get(\"password_posts\",0))') -ge 1 ]" || true
sleep 15
ts "fake GE after phase 1: $(stat "['stats']")"
ts "hosts the fake saw: $(stat "['hosts']")"

ts "== phase 2: ordinary sign-in (new credentials), discovery"
ts "the connector may POST the password again only 600 s after phase 1 (PASSWORD_GAP_S); waiting it out"
ctl "/callback?mode=recorded"
hub_py creds
waitfor 780 "3 machines proposed (after the connector's 10-min gap between password POSTs)" sh -c "{ echo 'PHASE=\"found\"'; cat $here/admit.py; } | docker exec -i bdh-e2e-hub /app/.venv/bin/python manage.py shell 2>/dev/null | grep -q 'Home Washer Dryer.*BDL Left\|BDL Left.*Home Washer Dryer' && { echo 'PHASE=\"found\"'; cat $here/admit.py; } | docker exec -i bdh-e2e-hub /app/.venv/bin/python manage.py shell 2>/dev/null | grep -q 'BDL Right'" || true
hub_py found
ts "password POSTs: $(curl -fs $CTL/stats | python3 -c 'import json,sys; print([e for e in json.load(sys.stdin)["events"] if "password" in e["what"]])')"
ts "fake GE: $(stat "['stats']")"

ts "== phase 3: Listen on (Machines card) for Home Washer Dryer"
hub_py listen

ts "== phase 4: forced websocket reconnect with a 3xx first (no second connection), then snapshots"
before_ws=$(stat "['stats'].get('ws_connections',0)")
before_snap=$(stat "['stats'].get('snapshot_requests',0)")
ctl "/ws_redirect?n=1"
ctl /drop
waitfor 180 "websocket back after the 3xx" sh -c "[ \$(curl -fs $CTL/stats | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"stats\"].get(\"ws_connections\",0))') -gt $before_ws ]" || true
sleep 5
ts "ws connections $before_ws -> $(stat "['stats'].get('ws_connections',0)"), snapshots $before_snap -> $(stat "['stats'].get('snapshot_requests',0)"), 3xx sent $(stat "['stats'].get('ws_redirects_sent',0)")"

ts "== phase 5: M0b replay x$SPEED with the broker (hub) stopped ${BROKER_STOP_S}s across the finish"
ctl /start
finish_at=$(python3 -c "print(int(415.27/$SPEED))")
# 30 s ahead of the finish, so the stop is confirmed (docker stop -t 10 can take 10 s) before the finish lands
stop_at=$(( finish_at > 60 ? finish_at - 30 : finish_at / 2 ))
sleep "$stop_at"
ts "stopping the hub (broker) $(( finish_at - stop_at ))s before the finish"
docker stop -t 10 bdh-e2e-hub >/dev/null
# The outage window starts only once docker inspect says the hub is down (summarize.py reads outage.json).
running=$(docker inspect -f '{{.State.Running}}' bdh-e2e-hub 2>/dev/null || echo unknown)
stop_confirmed=$(python3 -c "import time; print(round(time.time(), 3))")
ts "hub stopped (confirmed: Running=$running)"
sleep "$BROKER_STOP_S"
start_called=$(python3 -c "import time; print(round(time.time(), 3))")
python3 -c "import json,sys; print(json.dumps(dict(stop_confirmed=float(sys.argv[1]), running_after_stop={'false': False, 'true': True}.get(sys.argv[2], sys.argv[2]), start_called=float(sys.argv[3]), finish_at_offset=int(sys.argv[4]))))" \
    "$stop_confirmed" "$running" "$start_called" "$finish_at" > "$run/outage.json"
ts "starting the hub ($(python3 -c "print(round($start_called - $stop_confirmed, 1))") s after the confirmed stop)"
docker start bdh-e2e-hub >/dev/null
waitfor 180 "hub back" curl -fs http://localhost:8000/healthz
end_replay=$(python3 -c "print(int(901.72/$SPEED) + 30)")
while [ "$(( $(date +%s) - $(stat "['started']" | cut -d. -f1) ))" -lt "$end_replay" ]; do sleep 5; done
ts "replay done: $(stat "['stats']")"
ctl "/expires?s=3600"

if [ "$DURATION_S" -gt 0 ]; then
    ts "== recorded: holding until ${DURATION_S}s from start"
    while [ "$(( $(date +%s) - t0 ))" -lt "$DURATION_S" ]; do sleep 60; done
fi

ts "== waiting 75 s for the gateway's next sealed report"
sleep 75

ts "== results"
curl -fsS "$CTL/stats" > "$run/fakege_stats.json"
hub_py admit
hub_py egress
hub_py audit
docker exec -i bdh-e2e-supervisor python - < "$here/specdiff.py" > "$run/gspec_end.txt" 2>&1 || true
docker logs "$APPC" > "$run/app.log" 2>&1 || true
docker diff "$APPC" > "$run/docker_diff.txt" 2>&1 || true
docker inspect "$APPC" > "$run/app_inspect.json" 2>/dev/null || true
docker logs bdh-e2e-supervisor > "$run/supervisor.log" 2>&1 || true
docker logs "$gw" > "$run/gateway.log" 2>&1 || true
kill $sampler 2>/dev/null || true

if [ "${APP_MODE:-1}" = 1 ]; then
    ts "== app mode: D's packaged suite from inside the image, hardened, no network"
    bash "$here/app_mode.sh" "$CANDIDATE" "$run" "$RUN_ID" | sed 's/^/   /' || true
fi
if [ "${HUB_STAGE:-1}" = 1 ]; then
    ts "== hub mode stages A-F on the same stack (about 90 min)"
    set +e +o pipefail          # each step's result is evidence; a failed step is a FAIL row, not an abort
    source "$here/hub_stage.sh"
    set -e -o pipefail
    docker logs "$APPC" > "$run/hub/app.log" 2>&1 || true   # the main stage's app.log stays as it was
fi
set +e
python3 "$here/summarize.py" "$run" > "$run/summary.txt"
src=$?
set -e
cat "$run/summary.txt"
ts "== log dir $run; summarize exit $src"
exit "$src"   # non-zero when any gate fails or evidence is missing
