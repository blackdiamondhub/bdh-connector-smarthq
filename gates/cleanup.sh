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
c=$(docker ps -aq --filter "$f")
[ -z "$c" ] || { echo "containers: $(docker inspect -f '{{.Name}}' $c | tr -d / | tr '\n' ' ')"; docker rm -f $c >/dev/null; }
n=$(docker network ls -q --filter "$f")
[ -z "$n" ] || { echo "networks: $(docker network inspect -f '{{.Name}}' $n | tr '\n' ' ')"; docker network rm $n >/dev/null; }
v=$(docker volume ls -q --filter "$f")
[ -z "$v" ] || { echo "volumes: $(echo $v)"; docker volume rm $v >/dev/null; }
if [ -f "$pidf" ]; then
    pid=$(cat "$pidf")
    # ours only: the pid's command is run_stack's catalog server, serving from the same .work dir as the pid file
    if [ -n "$pid" ] && tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q 'http.server' \
        && [ "$(readlink "/proc/$pid/cwd" 2>/dev/null)" = "$(dirname "$(readlink -f "$pidf")")/catalog" ] ; then
        echo "catalog server pid $pid"
        kill "$pid"
    else
        echo "catalog pid file $pidf: pid ${pid:-none} is not this run's catalog server; left alone"
    fi
    rm -f "$pidf"
fi
left=$( { docker ps -aq --filter "$f"; docker network ls -q --filter "$f"; docker volume ls -q --filter "$f"; } | wc -l)
echo "run $id: $left labelled resources left"
