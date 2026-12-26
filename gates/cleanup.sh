#!/usr/bin/env bash
# Remove one gate run's resources, and nothing else: only containers, networks and volumes labelled
# org.blackdiamondhub.gate-run=<run id>, plus that run's catalog http.server if its pid file and command line
# are the run's own.
#   usage: gates/cleanup.sh <run id> [catalog pid file]
set -uo pipefail
id=${1:?usage: cleanup.sh <run id> [catalog pid file]}
case "$id" in gate-*) ;; *) echo "not a gate run id: $id" >&2; exit 2 ;; esac
f="label=org.blackdiamondhub.gate-run=$id"
pidf=${2:-$HOME/smarthq-gates/hub/tests/e2e/.work/catalog.pid}
# Never while another run is going. The lock is fixed (/tmp/bdh-smarthq-gates.lock). Called from run_gates.sh, this
# inherits that run's fd 9 on the lock file, and re-locking the same open file succeeds; a standalone call opens
# the lock itself. Either way flock must succeed: a flag in the environment proves nothing.
LOCK=/tmp/bdh-smarthq-gates.lock
if [ "$(readlink /proc/$$/fd/9 2>/dev/null)" != "$LOCK" ]; then
    exec 9>"$LOCK"
fi
flock -n 9 || { echo "REFUSING: a gate run is in progress (lock $LOCK); nothing removed" >&2; exit 3; }
c=$(docker ps -aq --filter "$f")
[ -z "$c" ] || { echo "containers: $(docker inspect -f '{{.Name}}' $c | tr -d / | tr '\n' ' ')"; docker rm -f $c >/dev/null; }
n=$(docker network ls -q --filter "$f")
[ -z "$n" ] || { echo "networks: $(docker network inspect -f '{{.Name}}' $n | tr '\n' ' ')"; docker network rm $n >/dev/null; }
v=$(docker volume ls -q --filter "$f")
[ -z "$v" ] || { echo "volumes: $(echo $v)"; docker volume rm $v >/dev/null; }
if [ -f "$pidf" ]; then
    pid=$(cat "$pidf")
    # ours only: the pid's command is run_stack's catalog server, serving from the same .work dir as the pid file,
    # and started by this run (its environment carries GATE_RUN_ID=<this run id>)
    if [ -n "$pid" ] && tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q 'http.server' \
        && [ "$(readlink "/proc/$pid/cwd" 2>/dev/null)" = "$(dirname "$(readlink -f "$pidf")")/catalog" ] \
        && tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null | grep -qx "GATE_RUN_ID=$id"; then
        echo "catalog server pid $pid"
        kill "$pid"
        rm -f "$pidf"
    else
        echo "catalog pid file $pidf: pid ${pid:-none} is not this run's catalog server; left alone"
    fi
fi
left=$( { docker ps -aq --filter "$f"; docker network ls -q --filter "$f"; docker volume ls -q --filter "$f"; } | wc -l)
echo "run $id: $left labelled resources left"
