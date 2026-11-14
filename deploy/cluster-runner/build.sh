#!/usr/bin/env bash
# Build the overwatch-cluster-runner image from a staged context.
#
#   deploy/cluster-runner/build.sh [--offline] [--no-cache] [tag]
#
# The context holds: this directory's Dockerfile and launcher.py; exactly the engine modules
# listed in modules.txt (the runner's import closure, held to the source by
# tests/test_cluster_runner.py); the PyYAML wheel, taken from deploy/scan-runner/artefacts
# and checked against the sha256 pinned in deploy/scan-runner/engines.lock (run
# deploy/scan-runner/fetch_artefacts.sh first); and the licence. Staging keeps the hub, the
# tests and every other engine module out of the image.
#
# --offline builds with --network=none (the base image must already be loaded; see
# deploy/scan-runner/fetch_artefacts.sh --save-base). Push the result to your registry and
# give the chart its digest (image.digest): the chart refuses a tag.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
FLAGS=()
TAG="overwatch-cluster-runner:dev"
for a in "$@"; do
  case "$a" in
    --offline) FLAGS+=(--network=none --pull=false) ;;
    --no-cache) FLAGS+=(--no-cache) ;;
    -*) echo "unknown option $a" >&2; exit 2 ;;
    *) TAG="$a" ;;
  esac
done

LOCK="${ROOT}/deploy/scan-runner/engines.lock"
ART="${ROOT}/deploy/scan-runner/artefacts"
read -r _n _v _k SHA WHEEL _u < <(grep -E '^pyyaml[[:space:]]' "$LOCK")
[ -f "${ART}/${WHEEL}" ] || { echo "!! missing ${WHEEL}: run deploy/scan-runner/fetch_artefacts.sh" >&2; exit 1; }

CTX="${HERE}/context"
rm -rf "$CTX"
mkdir -p "$CTX/overwatch/engine" "$CTX/wheels" "$CTX/licenses"
trap 'rm -rf "$CTX"' EXIT
cp "${HERE}/Dockerfile" "$CTX/"
cp "${HERE}/launcher.py" "$CTX/overwatch/launcher.py"
: > "$CTX/overwatch/engine/__init__.py"
while read -r mod; do
  case "$mod" in ''|'#'*) continue ;; esac
  cp "${ROOT}/engine/${mod}.py" "$CTX/overwatch/engine/"
done < "${HERE}/modules.txt"
cp "${ART}/${WHEEL}" "$CTX/wheels/"
printf '%s  %s\n' "$SHA" "$WHEEL" > "$CTX/wheels.sha256"
cp "${ROOT}/LICENSE" "$CTX/licenses/LICENSE"

docker build ${FLAGS[@]+"${FLAGS[@]}"} -t "$TAG" "$CTX"
echo ">> built ${TAG}"
