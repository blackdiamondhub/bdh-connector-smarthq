#!/usr/bin/env bash
# §5.3 hub mode on the exact candidate, after run_gates.sh's main stage (same stack, same fake GE, D running).
# Sourced by run_gates.sh; uses its $here $run $CTL $APPC $RUN_ID and helpers ts/ctl.
#   A  G-admit through the stack: an undeclared sensor through the real broker; an unbound machine's event
#   B  freshness matrix (§3.3): asleep, list offline, running+silent, removed
#   C  vendor outage (§3.3): socket down, nothing re-reported from memory, STALE
#   D  crash/handoff (§4.4): crash before commit, crash after commit with the broker down, disconnect,
#      disconnect -> connect (new binding_gen)
#   E  Accept lifetime (§1.7.4): needs_terms, save-first and tap-first races, push per state entry
#   F  MFA lifetime (§1.8.6): stalled Send, not_lan refusals, save-first and tap-first Send, stalled Verify,
#      wrong code, good code, tap audit, the wrong-code sweep
# Every step's raw result is a "<label> <json>" line in $run/hub/steps.txt; hubeval.py turns them into gates.
H=$run/hub
mkdir -p "$H"
steps=$H/steps.txt
DATA_VOL=bdh-app-smarthq-data
M01=D828C9000001 LEFT=D828C9000002
F1=D828C90000F1 F2=D828C90000F2 F3=D828C90000F3 F4=D828C90000F4

hm() {  # <label> <phase> [json arg]
    local o a=${3:-}
    [ -n "$a" ] || a='{}'
    o=$( { echo "PHASE=\"$2\""; echo "import json as _j; ARG=_j.loads(r'''$a''')"; cat "$here/hubmode.py"; } \
        | docker exec -i bdh-e2e-hub /app/.venv/bin/python manage.py shell 2>&1 | grep '^GATE ' | head -1 | cut -d' ' -f3-)
    echo "$1 ${o:-null}" >> "$steps"
    echo "   $1 ${o:-null}" | cut -c1-400
    LAST=${o:-null}
}
step() { echo "$1 $2" >> "$steps"; echo "   $1 $2" | cut -c1-400; }  # <label> <json>
jget() { python3 -c "import json,sys; d=json.loads(sys.argv[1]); print(eval('d'+sys.argv[2]))" "$1" "$2" 2>/dev/null; }
now() { python3 -c "import time; print(round(time.time(), 3))"; }
fake() { curl -fsS "$CTL/stats"; }
fake_events_since() {  # <epoch> -> json list of the fake's notes since then
    fake | python3 -c "import json,sys; t=float(sys.argv[1]); print(json.dumps([e for e in json.load(sys.stdin)['events'] if e['at']>=t]))" "$1"
}
setv() { ctl "/set?mac=$1&erd=$2&value=$3" >/dev/null; }
ntfy_since() {  # <epoch> -> json list of the phone pushes the hub handed to ntfy (the fake's sink) since then
    fake | python3 -c "import json,sys; t=float(sys.argv[1]); print(json.dumps([n for n in json.load(sys.stdin)['ntfy'] if n['at']>=t]))" "$1"
}
card_until() {  # <label> <secs> <python predicate on d> : read the card every 10 s until it holds
    local end=$(( $(date +%s) + $2 )) ok=0
    while [ "$(date +%s)" -lt "$end" ]; do
        hm "$1" card '{"slot": "w"}' >/dev/null
        if python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if ($3) else 1)" "$LAST" 2>/dev/null; then ok=1; break; fi
        sleep 10
    done
    step "$1.done" "{\"ok\": $( [ $ok = 1 ] && echo true || echo false ), \"last\": $LAST}"
}
app_up() {  # start the app container if it isn't running, then wait for its account card
    [ "$(docker inspect -f '{{.State.Running}}' "$APPC")" = true ] || docker start "$APPC" >/dev/null
    card_until "$1" 120 "d['status'] == 200 and d['state'] not in (None, 'starting')"
}
wipe_store() {  # <label>: stop the app, remove its store (smarthq.json: limits, runs, outbox), start it.
    docker stop -t 10 "$APPC" >/dev/null
    local before; before=$(docker inspect -f '{{.State.Running}}' "$APPC")
    docker run --rm --label "org.blackdiamondhub.gate-run=$RUN_ID" -v "$DATA_VOL:/d" alpine \
        sh -c 'rm -f /d/smarthq.json /d/.smarthq* /d/smarthq.json.*; ls -A /d | wc -l' > "$H/wipe-$1.txt"
    local wiped; wiped=$(date -u +%Y-%m-%dT%H:%M:%S)
    docker start "$APPC" >/dev/null
    step "$1.wipe" "{\"running_during_wipe\": $before, \"files_left\": $(cat "$H/wipe-$1.txt"), \"wiped\": \"$wiped\", \"started\": \"$(docker inspect -f '{{.State.StartedAt}}' "$APPC" | cut -c1-19)\"}"
    app_up "$1.up"
}
age_passwords() {  # <label>: with the app stopped, move the store's password debits back a day (stands in for
    # the next day: the plan allows 3 password sign-ins per hub per rolling 24 h). Everything else is kept.
    docker run --rm --label "org.blackdiamondhub.gate-run=$RUN_ID" -v "$DATA_VOL:/d" "$TOOLS_IMAGE" python -c '
import json
p = "/d/smarthq.json"
d = json.load(open(p))
pw = d["limits"]["passwords"]
d["limits"]["passwords"] = [t - 86400 - 60 for t in pw]
with open(p, "w") as f:
    json.dump(d, f)
print(json.dumps({"aged": len(pw)}))' > "$H/age-$1.txt"
    step "$1.aged" "{\"running\": $(docker inspect -f '{{.State.Running}}' "$APPC"), \"result\": $(cat "$H/age-$1.txt")}"
}
password_posts() { fake | python3 -c "import json,sys; print(json.load(sys.stdin)['stats'].get('password_posts', 0))"; }
wait_password_post() {  # <label> <secs> <count before>
    local end=$(( $(date +%s) + $2 ))
    while [ "$(date +%s)" -lt "$end" ] && [ "$(password_posts)" -le "$3" ]; do sleep 10; done
    step "$1" "{\"password_posts\": $(password_posts), \"before\": $3}"
}
run_finish() {  # <mac>: running for 70 s on the current connection, then the finish (sub-cycle 00, state 04)
    setv "$1" 0x2001 05; setv "$1" 0x2000 02; sleep 70
}
finish() { setv "$1" 0x2001 00; setv "$1" 0x2000 04; }
idle() { setv "$1" 0x2000 00; }
ops() { hm "$1" ops "{\"since\": $2${3:+, \"until\": $3}}"; }
psql_q() { docker exec bdh-e2e-db psql -U postgres -d hub -tAc "$1" 2>/dev/null | tr -d ' '; }
audit_n() {  # <op> <since epoch>: allowed audit rows for the op since then (the broker writes them on dispatch)
    psql_q "select count(*) from broker_auditentry where op='$1' and allowed and created >= to_timestamp($2)"
}
wait_audit() {  # <op> <since> <secs>: polls every 0.3 s; prints the epoch it was first seen, or nothing
    local end; end=$(python3 -c "import time; print(time.time() + $3)")
    while python3 -c "import time,sys; sys.exit(0 if time.time() < $end else 1)"; do
        [ "$(audit_n "$1" "$2")" -ge 1 ] 2>/dev/null && { now; return 0; }
        sleep 0.3
    done
    return 1
}
outbox_rows() {  # the store's outbox as [key kind, key type, delivery, state, attempts, key, serial, binding_gen,
    # created_at] plus "sent" (the store's last sent keys). Keys are the connector's own ids (serial + its
    # candidate id), no account data.
    docker run --rm --label "org.blackdiamondhub.gate-run=$RUN_ID" -v "$DATA_VOL:/d:ro" alpine cat /d/smarthq.json 2>/dev/null \
        | python3 -c "
import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    print(json.dumps({'read': False, 'rows': [], 'sent': []})); sys.exit()
rows = []
for i in d.get('outbox', []):
    key = str(i.get('key', ''))
    k = key.split(':')
    rows.append([k[0], k[1] if k[0] in ('popup', 'spoken', 'event') else '', i.get('delivery'), i.get('state'),
                 i.get('attempts'), key, i.get('serial'), i.get('binding_gen'), i.get('created_at')])
print(json.dumps({'read': True, 'rows': rows, 'sent': [str(k) for k in d.get('sent', [])]}))"
}
wait_row() {  # <secs> <python predicate on r = [kind, type, delivery, state, attempts]>: poll the store until a row holds
    local end=$(( $(date +%s) + $1 )) o
    while :; do
        o=$(outbox_rows)
        python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if any(($2) for r in d['rows']) else 1)" "$o" && break
        [ "$(date +%s)" -lt "$end" ] || break
        sleep 1
    done
    echo "$o"
}
# Network faults inside the app's own network namespace (helper image with iptables; the rules go with the
# container's namespace, so a kill/start of the app clears them).
NET_IMAGE=${NET_IMAGE:-smarthq-gates-net:local}
docker image inspect "$NET_IMAGE" >/dev/null 2>&1 || docker build -q -t "$NET_IMAGE" \
    --label org.blackdiamondhub.gate-test=local-only-never-push -f "$here/net.Dockerfile" "$here" >/dev/null
broker_addr() {  # the app's broker (the gateway): host and port from its own environment
    local u; u=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$APPC" | sed -n 's/^BDH_BROKER_URL=//p')
    GW=$(python3 -c "import sys, urllib.parse as p; print(p.urlsplit(sys.argv[1]).hostname)" "$u")
    GWPORT=$(python3 -c "import sys, urllib.parse as p; print(p.urlsplit(sys.argv[1]).port or 80)" "$u")
}
appnet() { docker run --rm --label "org.blackdiamondhub.gate-run=$RUN_ID" --network "container:$APPC" --cap-add NET_ADMIN "$NET_IMAGE" sh -c "$1"; }
lose_reply() {  # <rpc op>: the request reaches the broker and is answered, but the reply never reaches the app
    broker_addr
    appnet "iptables -A OUTPUT -p tcp -d $GW --dport $GWPORT -m string --algo bm --string 'rpc/$1' -j CONNMARK --set-mark 7 &&
            iptables -A INPUT -p tcp -s $GW --sport $GWPORT -m connmark --mark 7 -j DROP && iptables -S | grep -c 'mark 0x7'"
}
broker_block() {  # on|off: every connection from the app to the broker is reset (the hub never sees it)
    broker_addr
    local op=-A; [ "$1" = on ] || op=-D
    appnet "iptables $op OUTPUT -p tcp -d $GW --dport $GWPORT -j REJECT --reject-with tcp-reset && iptables -S OUTPUT | grep -c REJECT"
}
hub_healthy() { for i in $(seq 1 90); do curl -fs -o /dev/null http://localhost:8000/healthz && return 0; sleep 2; done; return 1; }
DONE_TITLE=$(docker run --rm --network none --label "org.blackdiamondhub.gate-run=$RUN_ID" --entrypoint python "$CANDIDATE" \
    -c "from smarthq.connector import texts; print(texts.DONE_TITLE)" 2>/dev/null)
done_pushes() {  # <since>: phone pushes at the sink whose title is the connector's done title (from D itself)
    ntfy_since "$1" | python3 -c "import json,sys; print(sum(1 for n in json.load(sys.stdin) if n['title'].endswith(sys.argv[1])))" "$DONE_TITLE"
}
hub_file() { docker exec bdh-e2e-hub test -f "$1"; }
held_race() {  # <label> <tap json, without hold_file> <password for the save>
    # The tap is held at its dispatch (install row locked, the signed call to the paused app in flight); only
    # then does the save POST start; it must be seen waiting on the row lock before the app is released.
    local L=$1 hf=/tmp/gate-hubmode/hold-$1 rf=/tmp/gate-hubmode/ready-$1 gf=/tmp/gate-hubmode/go-$1
    # The Settings page asks the app for its card, so the save's form is loaded while the app still runs; only
    # then is the app paused and the tap started (its 12 s/25 s deadline starts there).
    docker exec bdh-e2e-hub rm -f "$hf" "$rf" "$gf"
    ( hm "$L.save" save "{\"password\": \"$3\", \"ready_file\": \"$rf\", \"go_file\": \"$gf\"}" >/dev/null ) &
    local savejob=$!
    local end=$(( $(date +%s) + 60 )) held=false ready=false
    while [ "$(date +%s)" -lt "$end" ] && ! hub_file "$rf"; do sleep 0.2; done
    hub_file "$rf" && ready=true
    docker pause "$APPC" >/dev/null
    tT=$(now)
    ( hm "$L.tap" tap "$(python3 -c "import json,sys; d=json.loads(sys.argv[1]); d['hold_file']=sys.argv[2]; print(json.dumps(d))" "$2" "$hf")" >/dev/null ) &
    local tapjob=$!
    end=$(( $(date +%s) + 10 ))
    while [ "$(date +%s)" -lt "$end" ] && ! hub_file "$hf"; do sleep 0.1; done
    hub_file "$hf" && held=true
    local hold_at; hold_at=$(docker exec bdh-e2e-hub cat "$hf" 2>/dev/null || echo null)
    local tx_lock; tx_lock=$(psql_q "select count(*) from pg_locks l join pg_stat_activity a using (pid) where l.relation = 'broker_appinstall'::regclass and l.mode = 'RowShareLock' and a.state = 'idle in transaction'")
    local tap_running=false; kill -0 $tapjob 2>/dev/null && tap_running=true
    local go_at; go_at=$(now)
    docker exec bdh-e2e-hub touch "$gf"
    local waiting=0 save_running=false end2=$(( $(date +%s) + 8 ))
    while [ "$(date +%s)" -lt "$end2" ]; do
        waiting=$(psql_q "select count(*) from pg_stat_activity where wait_event_type = 'Lock' and query ilike '%broker_appinstall%'")
        [ "${waiting:-0}" -ge 1 ] 2>/dev/null && break
        sleep 0.2
    done
    kill -0 $savejob 2>/dev/null && save_running=true
    local seen_at; seen_at=$(now)
    docker unpause "$APPC" >/dev/null
    step "$L.race" "{\"held\": $held, \"ready\": $ready, \"paused_at\": $tT, \"hold_at\": $hold_at, \"tx_lock\": ${tx_lock:-0}, \"tap_running\": $tap_running, \"go_at\": $go_at, \"save_waiting\": ${waiting:-0}, \"save_running\": $save_running, \"seen_at\": $seen_at, \"released_at\": $(now)}"
    wait $tapjob $savejob
}

stage_start=$(now)
step stage.start "{\"t\": $stage_start, \"run_id\": \"$RUN_ID\"}"
# Phone pushes: the hub (host network) sends them to the fake's sink instead of ntfy.sh, so each push the hub
# hands to ntfy is counted once there (without a topic the hub answers delivered=false and the connector retries,
# so audit rows count attempts, not pushes). The hub's settings cache lives 30 s.
hm ntfy.setup ntfy_setup "{\"server\": \"$CTL/ntfy\"}"
sleep 35

# -- A. G-admit through the stack -------------------------------------------------------------------------
ts "== hub A: G-admit through the stack (an undeclared sensor through the real broker; an unbound machine)"
tA=$(now); since_log=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker exec -i "$APPC" python - > "$H/admit_exec.txt" 2>&1 <<'EOF'
from bdh_sdk import appliances as ap, rpc
rpc.install()   # the app's real broker client (without it the SDK uses its in-memory test backend)
ok = ap.report("smarthq-sa000003n", {"online": True, "not_in_contract": 7})
print("report returned", ok)
EOF
sleep 2
docker logs --since "$since_log" bdh-e2e-hub 2>&1 | grep -E 'appliances.report' > "$H/admit_hub_log.txt" || true
step A.exec "{\"exec\": $(python3 -c "import json,sys; print(json.dumps(open(sys.argv[1]).read()[-400:]))" "$H/admit_exec.txt"), \"hub_log\": $(python3 -c "import json,sys; print(json.dumps(open(sys.argv[1]).read().splitlines()[-4:]))" "$H/admit_hub_log.txt")}"
hm A.stored sensor_absent
tU=$(now)
# a run long enough to arm a pop-up on a bound machine (70 s, over the 60 s threshold), then its finish
run_finish $LEFT
tUf=$(now)
finish $LEFT
sleep 30
step A.left_run "{\"started\": $tU, \"finished\": $tUf}"
step A.left_events "$(fake_events_since "$tU")"
hm A.unbound unbound "{\"names\": [\"BDL Left\"], \"since\": $tU}"
idle $LEFT

# -- B. freshness matrix ---------------------------------------------------------------------------------
ts "== hub B: freshness (§3.3): F1 asleep, F2 list offline, F3 running then silent, F4 removed"
ctl "/machine?mac=$F1&serial=GT000001N&nickname=GateF1" >/dev/null
ctl "/machine?mac=$F2&serial=GT000002N&nickname=GateF2" >/dev/null
ctl "/machine?mac=$F3&serial=GT000003N&nickname=GateF3&state=02" >/dev/null
ctl "/machine?mac=$F4&serial=GT000004N&nickname=GateF4" >/dev/null
setv $F3 0x2001 05
ctl /drop >/dev/null
# D registers newly listed machines with the hub on its 600 s register timer (REGISTER_S), so allow one period
end=$(( $(date +%s) + 660 ))
until hm B.found serials >/dev/null; python3 -c "import json,sys; s=json.loads(sys.argv[1])['serials']; sys.exit(0 if all(x in s for x in ['GT000001N','GT000002N','GT000003N','GT000004N']) else 1)" "$LAST" 2>/dev/null; do
    [ "$(date +%s)" -lt "$end" ] || break; sleep 10
done
step B.fake_state "$(fake | python3 -c "import json,sys; d=json.load(sys.stdin); print(json.dumps({'listed': d.get('listed'), 'stats': d['stats'], 'open_sockets': d.get('open_sockets')}))")"
docker logs "$APPC" > "$H/app-B.log" 2>&1
hm B.listen listen '{"names": ["GateF1", "GateF2", "GateF3", "GateF4"]}'
# the report sampler: every change of each bound machine's newest reading, STALE, online and state
{ echo 'PHASE="sample"'; echo "import json as _j; ARG=_j.loads('{\"secs\": 2700}')"; cat "$here/hubmode.py"; } \
    | docker exec -i bdh-e2e-hub /app/.venv/bin/python manage.py shell 2>/dev/null | grep --line-buffered '^SAMPLE ' > "$H/samples_hub.txt" &
hsampler=$!
sleep 90
hm B.reporting fresh
tChange=$(now)
ctl "/machine?mac=$F2&online=OFFLINE" >/dev/null
ctl "/machine_remove?mac=$F4" >/dev/null
ctl /drop >/dev/null
sleep 45
ctl /drop >/dev/null
sleep 45
tSil=$(now)
ctl "/silence?mac=$F3&on=1" >/dev/null
step B.marks "{\"change\": $tChange, \"silence\": $tSil}"
ts "waiting 21.5 min: F3's quiet timer (600 s) + snapshot timeout, then the hub's 600 s STALE"
for i in $(seq 1 13); do sleep 100; hm "B.fresh$i" fresh >/dev/null; done
hm B.end fresh
step B.fake_events "$(fake_events_since "$tChange" | python3 -c "import json,sys; print(json.dumps([e for e in json.load(sys.stdin) if 'F' in e['what'][-14:] or 'snapshot' in e['what'] or 'machine' in e['what']]))")"
ctl "/silence?mac=$F3&on=0" >/dev/null
step B.unsilence "{\"t\": $(now)}"

# -- C. vendor outage ------------------------------------------------------------------------------------
ts "== hub C: vendor outage (no websocket endpoint for 11 min): nothing re-reported, STALE"
tOut=$(now)
ctl "/wss?r=503&n=1000" >/dev/null
ctl /drop >/dev/null
for i in $(seq 1 7); do sleep 100; hm "C.fresh$i" fresh >/dev/null; done
hm C.end fresh
ctl "/wss?clear=1" >/dev/null
tBack=$(now)
step C.marks "{\"outage\": $tOut, \"back\": $tBack}"
sleep 150
hm C.recovered fresh
kill "$hsampler" 2>/dev/null || true   # its shell in the hub ends by itself (secs) or with the hub stop in D2

# -- D. crash/handoff on Home Washer Dryer (01) ----------------------------------------------------------
ts "== hub D: crash/handoff (§4.4) on Home Washer Dryer"
idle $M01; sleep 5
# D1: connector crash before the commit -> no pop-up
t=$(now); run_finish $M01
docker pause "$APPC" >/dev/null; finish $M01; sleep 3
docker kill "$APPC" >/dev/null 2>&1 || { docker unpause "$APPC" >/dev/null; docker kill "$APPC" >/dev/null; }
step D1.killed "{\"state\": \"$(docker inspect -f '{{.State.Status}}' "$APPC")\"}"
app_up D1.up; sleep 75
ops D1.ops "$t"
idle $M01; sleep 5
# D2: commit with the broker (hub) down, crash after the commit before the send -> one pop-up after restart
t=$(now); run_finish $M01
docker stop -t 10 bdh-e2e-hub >/dev/null
finish $M01
# The finish is committed once the outbox holds a row for it: the saved event (event:done:...) or, once planned,
# its deliveries (popup:done:..., done:..., spoken:done:...). Rows only: keys and states, nothing else.
end=$(( $(date +%s) + 60 )) committed='{"rows": [], "read": false}'
while [ "$(date +%s)" -lt "$end" ]; do
    committed=$(docker run --rm --label "org.blackdiamondhub.gate-run=$RUN_ID" -v "$DATA_VOL:/d:ro" alpine cat /d/smarthq.json 2>/dev/null \
        | python3 -c "import json,sys; d=json.load(sys.stdin); print(json.dumps({'read': True, 'rows': [[i.get('key','').split(':')[0] + ':' + i.get('key','').split(':')[1], i.get('state')] for i in d.get('outbox', []) if 'done:' in str(i.get('key',''))]}))" 2>/dev/null \
        || echo '{"rows": [], "read": false}')
    python3 -c "import json,sys; sys.exit(0 if json.loads(sys.argv[1])['rows'] else 1)" "$committed" && break; sleep 3
done
docker kill "$APPC" >/dev/null
step D2.committed "$committed"
docker start bdh-e2e-hub >/dev/null
for i in $(seq 1 90); do curl -fs -o /dev/null http://localhost:8000/healthz && break; sleep 2; done
app_up D2.up; sleep 90
ops D2.ops "$t"
idle $M01; sleep 5
# D3: disconnect between the finish and the send -> dropped. The broker is unreachable from the app (reset in
# its namespace), so the finish is saved and its pop-up row held in /data (the strict reads fail); the row is
# seen stored before the disconnect, then the broker comes back and the row goes without a send. The row is
# identified by its key (serial + the finish's candidate id), its binding_gen (the binding then turned off)
# and its creation after the injected finish; after: that key is neither pending nor in the sent keys.
t=$(now); run_finish $M01
step D3.block "{\"rules\": $(broker_block on)}"
step D3.finish "{\"t\": $(now)}"
finish $M01
step D3.held "$(wait_row 60 "r[0] == 'popup' and r[1] == 'done' and r[3] == 'pending'")"
hm D3.off off_direct '{"name": "Home Washer Dryer"}'
step D3.unblock "{\"rules\": $(broker_block off)}"
sleep 90
ops D3.ops "$t"
step D3.after "$(outbox_rows)"
hm D3.relisten listen '{"names": ["Home Washer Dryer"]}'
idle $M01; sleep 30
# D4: disconnect -> connect (same key, new binding_gen) while the finish is held -> dropped, nothing to the new binding
hm D4.serials serials
serials=$(jget "$LAST" "['serials']" | python3 -c "import ast,json,sys; print(json.dumps(ast.literal_eval(sys.stdin.read())))")
t=$(now); run_finish $M01
step D4.block "{\"rules\": $(broker_block on)}"
step D4.finish "{\"t\": $(now)}"
finish $M01
step D4.held "$(wait_row 60 "r[0] == 'popup' and r[1] == 'done' and r[3] == 'pending'")"
hm D4.off off_direct '{"name": "Home Washer Dryer"}'
hm D4.on on_direct "{\"name\": \"Home Washer Dryer\", \"serials\": $serials}"
step D4.unblock "{\"rules\": $(broker_block off)}"
sleep 90
ops D4.ops "$t"
step D4.after "$(outbox_rows)"
idle $M01; sleep 5

# -- G. delivery handoff on the hub (§4.4): the hub accepts, the connector dies before recording it ----------
ts "== hub G: hub accepts, connector crashes before recording (pop-up in_flight; phone deduped; phone across a hub restart)"
# G1 pop-up: the hub takes alerts.push but its reply is lost; the worker is killed while the row is in_flight
t=$(now); run_finish $M01
step G1.arm "{\"rules\": $(lose_reply alerts.push)}"
finish $M01
seen=$(wait_audit alerts.push "$t" 40)
docker kill "$APPC" >/dev/null 2>&1
step G1.cut "{\"audit_seen\": ${seen:-null}, \"killed\": $(now), \"state\": \"$(docker inspect -f '{{.State.Status}}' "$APPC")\", \"store\": $(outbox_rows)}"
app_up G1.up; sleep 60
ops G1.ops "$t"
step G1.after "$(outbox_rows)"
idle $M01; sleep 5
# G3 phone across a hub restart: hub accepts notify.phone (reply lost), connector killed, hub restarted (its
# in-memory dedupe is gone), connector retries -> the plan's accepted residual: one duplicate, no more
hm G3.tick setting '{"key": "phone_alerts", "values": ["done", "signin"]}'
sleep 40
t=$(now); run_finish $M01
step G3.arm "{\"rules\": $(lose_reply notify.phone)}"
finish $M01
seen=$(wait_audit notify.phone "$t" 40)
docker kill "$APPC" >/dev/null 2>&1
step G3.cut "{\"audit_seen\": ${seen:-null}, \"killed\": $(now), \"store\": $(outbox_rows)}"
docker restart -t 10 bdh-e2e-hub >/dev/null
step G3.hub "{\"healthy\": $(hub_healthy && echo true || echo false), \"started\": \"$(docker inspect -f '{{.State.StartedAt}}' bdh-e2e-hub | cut -c1-19)\"}"
app_up G3.up; sleep 120
ops G3.ops "$t"
step G3.ntfy "{\"done_pushes\": $(done_pushes "$t"), \"title_known\": $( [ -n "$DONE_TITLE" ] && echo true || echo false)}"
step G3.after "$(outbox_rows)"
idle $M01; sleep 5
# G2 phone with the hub up: hub accepts notify.phone (reply lost), connector killed, restarted: its retries
# carry the same key and the hub's dedupe absorbs them -> one push
t=$(now); run_finish $M01
step G2.arm "{\"rules\": $(lose_reply notify.phone)}"
finish $M01
seen=$(wait_audit notify.phone "$t" 40)
docker kill "$APPC" >/dev/null 2>&1
step G2.cut "{\"audit_seen\": ${seen:-null}, \"killed\": $(now), \"store\": $(outbox_rows)}"
app_up G2.up; sleep 150
ops G2.ops "$t"
step G2.ntfy "{\"done_pushes\": $(done_pushes "$t"), \"title_known\": $( [ -n "$DONE_TITLE" ] && echo true || echo false)}"
step G2.store "$(outbox_rows)"
# untick done: the deduped item is dropped at its next attempt (fence: preference off), nothing more is sent
hm G2.untick setting '{"key": "phone_alerts", "values": ["signin"]}'
idle $M01
sleep 40

# -- E. Accept lifetime -----------------------------------------------------------------------------------
ts "== hub E: Accept (§1.7.4), MFA off, GE's terms page on"
ctl "/signin?mfa=0&terms=1" >/dev/null
# Terms hand back through a followed /oauth2/auth hop, where only a callback carrying our state is taken (b3
# ruling 1): E runs with the state echoed. F goes back to the recorded state-less shape for its Verify.
ctl "/callback?mode=echo" >/dev/null
tE=$(now)
p=$(password_posts)
wipe_store E0
# E0: the install's sign-in (#1 of the day's 3) lands on GE's terms
wait_password_post E0.p 120 "$p"
card_until E0.terms 90 "d['state'] == 'needs_terms' and d['challenge']"
# E1 save-first, new password: the admin's save lands before the tap -> stale, nothing sent to GE; the new
# password signs in (#2) once 600 s have passed since #1
hm E1.card card '{"slot": "a"}'
hm E1.save save '{"password": "X"}'
tT=$(now)
hm E1.tap tap '{"slot": "a", "action": "accept"}'
step E1.fake "$(fake_events_since "$tT")"
p=$(password_posts)
ts "the connector may POST the new password only 600 s after the last one; waiting"
wait_password_post E1.p 720 "$p"
card_until E1.terms 90 "d['state'] == 'needs_terms' and d['challenge']"
# E2 Accept while the worker is stalled (D has no stall hook: the whole app is frozen): the hub gives up
# (no_answer); once thawed the queued request is past its signed deadline, so nothing goes to GE; the card
# redraws with a new challenge that works (E3 taps it)
hm E2.card card '{"slot": "b"}'
docker pause "$APPC" >/dev/null
tT=$(now)
( hm E2.tap tap '{"slot": "b", "action": "accept"}' >/dev/null ) &
tapjob=$!
sleep 20
docker unpause "$APPC" >/dev/null
step E2.thawed "{\"t\": $(now)}"
wait $tapjob
sleep 15
step E2.fake "$(fake_events_since "$tT")"
card_until E2.terms 60 "d['state'] == 'needs_terms' and d['challenge']"
# E3 tap-first, new password: Accept held at its dispatch, the save (new password Y) starts and waits on the
# install row; released: one terms POST on X's attempt, then the save commits and Y signs in (#3) after the gap
hm E3.card card '{"slot": "c"}'
p=$(password_posts)
held_race E3 '{"slot": "c", "action": "accept"}' Y
step E3.fake "$(fake_events_since "$tT")"
ts "the connector may POST the new password only 600 s after the last one; waiting"
wait_password_post E3.p 720 "$p"
step E3.fake_all "$(fake_events_since "$tT")"
card_until E3.terms 90 "d['state'] == 'needs_terms' and d['challenge']"
# E4 tap-first, same-value save: Accept held, the save waits, Accept completes -> signed in, no password POST
hm E4.card card '{"slot": "d"}'
p=$(password_posts)
held_race E4 '{"slot": "d", "action": "accept"}' Y
step E4.fake "$(fake_events_since "$tT")"
ctl "/signin?mfa=0&terms=0" >/dev/null
card_until E4.ok 120 "d['state'] == 'ok'"
sleep 60
step E4.p "{\"password_posts\": $(password_posts), \"before\": $p}"
ops E.ops "$tE"
step E.ntfy "$(ntfy_since "$tE")"

# -- F. MFA lifetime --------------------------------------------------------------------------------------
ts "== hub F: MFA (§1.8.6), MFA on"
ctl "/signin?mfa=1&terms=0" >/dev/null
ctl "/callback?mode=recorded" >/dev/null
tF=$(now)
p=$(password_posts)
# GE revokes the token: queued while the app is stopped, so the restart's first refresh grant (it holds no
# access token after a restart) gets the 400. The store is kept: a wiped store has a new salt, so the vault's
# session record no longer matches and the connector would treat it as a first sign-in (no refresh, no push).
docker stop -t 10 "$APPC" >/dev/null
age_passwords F0
ctl "/refresh?r=400" >/dev/null
step F0.revoke "{\"running_during_revoke\": $(docker inspect -f '{{.State.Running}}' "$APPC"), \"queue\": $(fake | python3 -c "import json,sys; print(json.dumps(json.load(sys.stdin)['refresh_queue']))")}"
docker start "$APPC" >/dev/null
# the refused refresh makes one automatic password sign-in (E's debits were aged a day, so no gap or daily limit)
ts "waiting for the automatic password sign-in"
wait_password_post F1.p1 720 "$p"
step F1.refresh "$(fake | python3 -c "import json,sys; d=json.load(sys.stdin); print(json.dumps({'queue': d['refresh_queue'], 'refresh_grants': d['stats'].get('refresh_grants', 0)}))")"
card_until F1.mfa 90 "d['state'] == 'needs_mfa' and d['stage'] == 'send' and d['challenge']"
# stalled Send: the app frozen past the hub's 30 s timeout -> no_answer; after it thaws, nothing goes to GE
hm F2.card card '{"slot": "a"}'
docker pause "$APPC" >/dev/null
tT=$(now)
( hm F2.tap tap '{"slot": "a", "action": "mfa_send"}' >/dev/null ) &
tapjob=$!
sleep 35
docker unpause "$APPC" >/dev/null
wait $tapjob
sleep 15
step F2.fake "$(fake_events_since "$tT")"
# not_lan: public peer, X-Forwarded-For, Cloudflare header -> refused before the challenge is touched
hm F3.card card '{"slot": "b"}'
for v in public xff cf; do hm "F3.$v" tap "{\"slot\": \"b\", \"action\": \"mfa_send\", \"variant\": \"$v\"}"; done
# save-first on Send with a new password -> stale, nothing sent
hm F4.card card '{"slot": "c"}'
hm F4.save save '{"password": "X"}'
tT=$(now)
hm F4.tap tap '{"slot": "c", "action": "mfa_send"}'
step F4.fake "$(fake_events_since "$tT")"
p=$(password_posts)
wait_password_post F4.p2 720 "$p"
card_until F4.mfa 90 "d['state'] == 'needs_mfa' and d['stage'] == 'send' and d['challenge']"
ts "the Send's own password POST may go only 600 s after the last one; waiting"
sleep 610
# F5 tap-first Send, new password: Send held at its dispatch, the save (new password W) starts and waits on the
# install row; released: the Send's own password sign-in (#3), chooser, A, B; then the save commits. W's
# sign-in would be #4 of the day: deferred by the daily limit (no password POST)
hm F5.card card '{"slot": "d"}'
held_race F5 '{"slot": "d", "action": "mfa_send"}' W
step F5.fake "$(fake_events_since "$tT")"
p=$(password_posts)
sleep 60
step F5.p "{\"password_posts\": $(password_posts), \"before\": $p}"
step F5.fake_all "$(fake_events_since "$tT")"
hm F5.after card '{"slot": "w"}'
# the next day for the budget: with the app stopped, its debits move back a day; it starts in "starting" and
# signs in with W by itself (mfa_reason first: needs_mfa, no push)
docker stop -t 10 "$APPC" >/dev/null
age_passwords F5
p=$(password_posts)
docker start "$APPC" >/dev/null
wait_password_post F5.p2 180 "$p"
card_until F5.mfa 90 "d['state'] == 'needs_mfa' and d['stage'] == 'send' and d['challenge']"
ts "the Send's own password POST may go only 600 s after the last one; waiting"
sleep 610
hm F5b.card card '{"slot": "h"}'
tT=$(now)
hm F5b.tap tap '{"slot": "h", "action": "mfa_send"}'
step F5b.fake "$(fake_events_since "$tT")"
card_until F5.code 90 "d['state'] == 'needs_mfa' and d['stage'] == 'code' and d['challenge']"
# stalled Verify: frozen past the 15 s timeout -> no_answer; nothing verified after it thaws
hm F6.card card '{"slot": "e"}'
docker pause "$APPC" >/dev/null
tT=$(now)
( hm F6.tap tap '{"slot": "e", "action": "mfa_verify", "code": "good"}' >/dev/null ) &
tapjob=$!
sleep 20
docker unpause "$APPC" >/dev/null
wait $tapjob
sleep 10
step F6.fake "$(fake_events_since "$tT")"
card_until F6.code 60 "d['state'] == 'needs_mfa' and d['stage'] == 'code' and d['challenge']"
# wrong code (spaces and CRLF around it), then the right one
hm F7.card card '{"slot": "f"}'
hm F7.tap tap '{"slot": "f", "action": "mfa_verify", "code": "wrong"}'
# F8 + L1 (the lock-overlap gate, #592 ruling): the right code on tab A (slot g) while the fake holds the code
# grant, so A's finish holds the account lock; tab B (slot l, drawn at the same code stage) taps Verify and is
# held at its dispatch with the install row locked; then the grant is released, A's fenced vault write blocks on
# B's row lock, B answers "error" about 2 s after that wait starts (nothing sent to GE), and A's write lands.
hm F8.card card '{"slot": "g"}'
hm L1.card card '{"slot": "l"}'
hm L1.before secret_rev
lw=/tmp/gate-hubmode/ready-L1w hf=/tmp/gate-hubmode/hold-L1 brf=/tmp/gate-hubmode/ready-L1 bgf=/tmp/gate-hubmode/go-L1
docker exec bdh-e2e-hub rm -f "$lw" "$hf" "$brf" "$bgf"
( hm L1.watch lockwatch "{\"secs\": 45, \"ready_file\": \"$lw\"}" >/dev/null ) &
watchjob=$!
( hm L1.tap tap "{\"slot\": \"l\", \"action\": \"mfa_verify\", \"code\": \"good\", \"hold_file\": \"$hf\", \"ready_file\": \"$brf\", \"go_file\": \"$bgf\"}" >/dev/null ) &
ltapjob=$!
end=$(( $(date +%s) + 60 ))
while [ "$(date +%s)" -lt "$end" ] && ! { hub_file "$lw" && hub_file "$brf"; }; do sleep 0.2; done
ctl "/stall_code?on=1" >/dev/null
tT=$(now)
hm F8.tap tap '{"slot": "g", "action": "mfa_verify", "code": "good"}'
stalled=null end=$(( $(date +%s) + 15 ))
while [ "$(date +%s)" -lt "$end" ]; do
    stalled=$(fake_events_since "$tT" | python3 -c "import json,sys; e=[x['at'] for x in json.load(sys.stdin) if x['what']=='code_grant held']; print(e[0] if e else 'null')")
    [ "$stalled" != null ] && break; sleep 0.2
done
go_at=$(now)
docker exec bdh-e2e-hub touch "$bgf"
held=false end=$(( $(date +%s) + 5 ))
while [ "$(date +%s)" -lt "$end" ] && ! hub_file "$hf"; do sleep 0.1; done
hub_file "$hf" && held=true
sleep 0.5
hold_at=$(docker exec bdh-e2e-hub cat "$hf" 2>/dev/null || echo null)
tx_lock=$(psql_q "select count(*) from pg_locks l join pg_stat_activity a using (pid) where l.relation = 'broker_appinstall'::regclass and l.mode = 'RowShareLock' and a.state = 'idle in transaction'")
btap_running=false; kill -0 $ltapjob 2>/dev/null && btap_running=true
rel_at=$(now)
ctl "/stall_code?release=1" >/dev/null
step L1.race "{\"stalled_at\": $stalled, \"go_at\": $go_at, \"held\": $held, \"hold_at\": $hold_at, \"tx_lock\": ${tx_lock:-0}, \"b_running\": $btap_running, \"released_at\": $rel_at}"
wait $ltapjob $watchjob
hm L1.after secret_rev
card_until F8.ok 120 "d['state'] == 'ok'"
step F8.fake "$(fake_events_since "$tT")"
ops F.ops "$tF"
step F.ntfy "$(ntfy_since "$tF")"

# R9-1 sweep: the wrong code in any form, anywhere but the fake's own memory
ts "== hub F9: wrong-code sweep (app, hub, supervisor, gateway logs, the hub database, /data, tap replies)"
sw=$H/sweep
mkdir -p "$sw"
docker logs "$APPC" > "$sw/app.log" 2>&1
docker logs bdh-e2e-hub > "$sw/hub.log" 2>&1
docker logs bdh-e2e-supervisor > "$sw/supervisor.log" 2>&1
docker logs bdh-gateway > "$sw/gateway.log" 2>&1
docker exec bdh-e2e-db pg_dump -U postgres hub > "$sw/hub.sql" 2>/dev/null
docker run --rm --label "org.blackdiamondhub.gate-run=$RUN_ID" -v "$DATA_VOL:/d:ro" alpine sh -c 'cat /d/* 2>/dev/null' > "$sw/data.txt"
hits=$(grep -lP '9\s*4\s*7\s*1\s*2\s*6' "$sw"/* 2>/dev/null | xargs -r -n1 basename | python3 -c "import json,sys; print(json.dumps(sys.stdin.read().split()))")
step F9.sweep "{\"files\": $(ls "$sw" | python3 -c "import json,sys; print(json.dumps(sys.stdin.read().split()))"), \"hits\": $hits, \"sql_bytes\": $(wc -c < "$sw/hub.sql"), \"data_bytes\": $(wc -c < "$sw/data.txt")}"
rm -f "$sw/hub.sql" "$sw/data.txt"   # not kept: the run dir holds no database dump or store copy
docker logs "$APPC" > "$H/app-end.log" 2>&1
step stage.end "{\"t\": $(now)}"
python3 "$here/hubeval.py" "$run" | tee "$H/summary.txt"
