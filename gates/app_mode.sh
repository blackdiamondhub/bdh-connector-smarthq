#!/usr/bin/env bash
# App mode (§5.3) on the exact candidate: the connector's packaged suite (replay §4.2–4.4, sign-in/Accept/MFA
# §1.4/§1.7.4/§1.8.6 against the in-process fake GE with MFA pages, outbox crash/handoff, freshness, restart)
# run FROM THE IMAGE's own site-packages, never from a checkout, under the supervisor's hardening flags.
# The memory limit is a test-sandbox limit, not the product cap: the whole suite runs in one process and its
# high-water mark (183 MiB measured on 0.1.0b2, 249 tests) exceeds 128m. The product's memory is gated by
# G-cap and G-mem on the real stack (ruling on #592).
# usage: app_mode.sh <image ref> <out dir> [run id]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
IMG=$1 OUT=$2 RUN_ID=${3:-gate-$$}
TOOLS_IMAGE=${TOOLS_IMAGE:-smarthq-gates-tools:local}
mkdir -p "$OUT"
site=$(docker run --rm --network none --entrypoint python "$IMG" -c \
    "import os, smarthq; print(os.path.dirname(os.path.dirname(smarthq.__file__)))")
# The fake's certs need cryptography, which the runtime doesn't ship: make them with D's own fakege.make_certs
# (D's files copied out of the image, not a checkout) in the tools image.
x=$(mktemp -d)
cid=$(docker create --label "org.blackdiamondhub.gate-run=$RUN_ID" "$IMG")
docker cp -q "$cid:$site/smarthq" "$x/smarthq"
docker rm "$cid" >/dev/null
mkdir -p "$x/certs"
docker run --rm --network none -u "$(id -u):$(id -g)" --label "org.blackdiamondhub.gate-run=$RUN_ID" \
    -v "$x:/x" -e PYTHONPATH=/x "$TOOLS_IMAGE" python -c \
    "from smarthq.tests.fakege import make_certs; print(make_certs('/x/certs'))" >/dev/null
chmod 755 "$x/certs"; chmod 644 "$x/certs"/*.pem
echo "image $IMG id $(docker image inspect -f '{{.Id}}' "$IMG")" > "$OUT/app_mode.txt"
echo "suite from $site/smarthq/tests (inside the image)" >> "$OUT/app_mode.txt"
set +e
docker run --rm --network none --read-only --tmpfs /tmp --user 10001:10001 --cap-drop ALL \
    --security-opt no-new-privileges:true --memory 256m --memory-swap 256m --pids-limit 128 \
    --label "org.blackdiamondhub.gate-run=$RUN_ID" -v "$x/certs:/certs:ro" -e SMARTHQ_TEST_CERTS=/certs \
    -w /tmp --entrypoint python "$IMG" -m unittest discover -v -s "$site/smarthq/tests" -t "$site" \
    > "$OUT/app_mode.log" 2>&1
rc=$?
set -e
rm -rf "$x"
tail -3 "$OUT/app_mode.log" >> "$OUT/app_mode.txt"
echo "rc $rc" >> "$OUT/app_mode.txt"
cat "$OUT/app_mode.txt"
exit $rc
