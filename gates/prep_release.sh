#!/usr/bin/env bash
# Make the CAND_DIR for a released version: the release's bdh-app.json and wheel, plus base.txt (the runtime
# image the catalog built D on: the catalog entry's "base"). Needs an authenticated gh.
#
#   bash gates/prep_release.sh 0.1.0b1 ghcr.io/blackdiamondhub/bdh-app-runtime@sha256:<base> out/release-0.1.0b1
#
# Then copy the dir to builder.mi and run: CANDIDATE=ghcr.io/...@sha256:<D> CAND_DIR=<dir> bash gates/run_gates.sh
set -euo pipefail
version=${1:?version}; base=${2:?base image ref from the catalog entry}; out=${3:?out dir}
repo=${REPO:-blackdiamondhub/bdh-connector-smarthq}
mkdir -p "$out"
gh release download "v$version" -R "$repo" -D "$out" --clobber -p bdh-app.json -p '*.whl' -p bdh-lock.txt
echo "$base" > "$out/base.txt"
( cd "$out" && sha256sum ./*.whl )
python3 -c "import json,sys; m=json.load(open(sys.argv[1])); assert m['version']==sys.argv[2], m['version']" \
    "$out/bdh-app.json" "$version"
echo "ready: $out"
