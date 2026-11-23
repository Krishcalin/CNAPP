#!/usr/bin/env bash
# Build the overwatch-scan image from a staged context.
#
#   deploy/scan-runner/build.sh [--offline] [--no-cache] [tag]
#
# The context is assembled from: this directory's Dockerfile, engines.lock, entrypoint.sh
# and rules/; the verified artefacts (fetch_artefacts.sh); the three MonitorCloud Python files
# the image runs (engine/cnapp_scan_runner.py, engine/cnapp_pipeline_audit.py,
# engine/cnapp_modelscan.py); and the licence texts. Staging keeps the repository (tests, frontend, hub) out of the image.
#
# --offline builds with --network=none. The base image must then already be in the local
# image store: `docker load -i artefacts/base-image.tar` (fetch_artefacts.sh --save-base
# writes it). The engines never need the network: they are files in the context.
# --no-cache rebuilds every layer (a release build).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
FLAGS=()
TAG="overwatch-scan:dev"
for a in "$@"; do
  case "$a" in
    --offline) FLAGS+=(--network=none --pull=false) ;;
    --no-cache) FLAGS+=(--no-cache) ;;
    -*) echo "unknown option $a" >&2; exit 2 ;;
    *) TAG="$a" ;;
  esac
done

ART="${HERE}/artefacts"
while read -r name version kind sha file url; do
  case "$name" in ''|'#'*) continue ;; esac
  [ -f "${ART}/${file}" ] || { echo "!! missing artefact ${file}: run fetch_artefacts.sh first" >&2; exit 1; }
done < "${HERE}/engines.lock"

CTX="${HERE}/context"
rm -rf "$CTX"
mkdir -p "$CTX/overwatch" "$CTX/licenses" "$CTX/artefacts"
trap 'rm -rf "$CTX"' EXIT
cp "${HERE}/Dockerfile" "${HERE}/engines.lock" "${HERE}/entrypoint.sh" "$CTX/"
cp -R "${HERE}/rules" "$CTX/rules"
while read -r name version kind sha file url; do
  case "$name" in ''|'#'*) continue ;; esac
  cp "${ART}/${file}" "$CTX/artefacts/"
done < "${HERE}/engines.lock"
cp "${ROOT}/engine/cnapp_scan_runner.py" "${ROOT}/engine/cnapp_pipeline_audit.py" \
   "${ROOT}/engine/cnapp_modelscan.py" "$CTX/overwatch/"
cp "${ROOT}/LICENSE" "$CTX/licenses/LICENSE"
cp "${ROOT}/docs/SCAN_RUNNER_LICENSES.md" "$CTX/licenses/SCAN_RUNNER_LICENSES.md"

docker build ${FLAGS[@]+"${FLAGS[@]}"} -t "$TAG" "$CTX"
echo ">> built ${TAG}"
