#!/bin/sh
# overwatch-docker-run.sh: how a CI wrapper starts the overwatch-scan runner on a host with
# a Docker daemon (GitHub Actions, Jenkins, Azure DevOps, AWS CodeBuild, CircleCI). Every
# such wrapper runs THIS script; tests/test_ci_wrappers.py holds each embedded copy to
# this file byte for byte, and runs it against a fake docker and the runner's parser.
#
#   * the runner image must be pinned by digest (name@sha256:<64 hex>): a tag can move;
#   * the ingest token and the dedup salt reach the container by NAME (`-e OW_TOKEN`):
#     docker copies the value from this process's environment, so no command line holds it;
#   * the checkout is mounted read-only at /src, and each file the runner reads (a hub CA,
#     an image archive, your Opengrep rules) is mounted read-only on its own;
#   * the exit code is the runner's: 0 complete, 1 findings at or above fail-on,
#     2 incomplete (never a pass). Nothing here turns a non-zero exit into zero.
#
# Inputs, all environment variables (set by the wrapper from its inputs and secret store):
#   OW_RUNNER_IMAGE  required, digest-pinned        OW_SRC  directory to scan (default .)
#   OW_HUB_URL OW_ACCOUNT OW_WORKSPACE OW_TARGET_RESOURCE OW_FAIL_ON OW_OFFLINE
#   OW_TRIVY_DB_REPOSITORY OW_IMAGE OW_ENGINES OW_SKIP_ENGINES     (passed through)
#   OW_SCM_RUN OW_SCM_SHA  set by a pipeline the hub dispatched (P1.5; passed through)
#   OW_HUB_CA_FILE OW_IMAGE_ARCHIVE OW_TRIVY_CACHE_DIR OW_OPENGREP_RULES  (host paths, mounted)
#   OW_OUT           host directory the results are copied back to (optional)
#   OW_TOKEN OW_SECRET_SALT                          (from the secret store; by name only)
set -eu

fail() {
  echo "overwatch-scan: $*" >&2
  exit 2
}
# Under `set -e` a command that fails unexpectedly ends the script with ITS status, usually
# 1, which a pipeline reads as "findings". Every command that can fail before docker runs
# is therefore followed by `|| exit 2` or `|| fail`: an incomplete run is 2, never 1.

IMAGE="${OW_RUNNER_IMAGE:-}"
case "$IMAGE" in
  '' | -* | *[[:space:]]*) fail "OW_RUNNER_IMAGE is not set, starts with '-', or holds whitespace" ;;
esac
printf '%s' "$IMAGE" | grep -Eq '^[A-Za-z0-9][^@]*@sha256:[0-9a-f]{64}$' ||
  fail "the runner image must be pinned by digest (registry/overwatch-scan@sha256:<64 hex>), not $IMAGE"

# Absolute path of an existing file or directory, refusing what a bind mount cannot carry.
abspath() {
  case "$1" in
    *,* | *[[:space:]]*) fail "$2: a path holding a comma or whitespace cannot be mounted: $1" ;;
  esac
  if [ -d "$1" ]; then
    (cd "$1" && pwd -P)
  elif [ -f "$1" ]; then
    printf '%s/%s\n' "$(cd "$(dirname "$1")" && pwd -P)" "$(basename "$1")"
  else
    fail "$2: $1 does not exist"
  fi
}

SRC="$(abspath "${OW_SRC:-.}" OW_SRC)" || exit 2
[ -d "$SRC" ] || fail "OW_SRC: $SRC is not a directory"
NAME="overwatch-scan-$$-$(date +%s)" || exit 2

set -- run --name "$NAME" --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,source=$SRC,target=/src,readonly" \
  -e OW_RUNNER_IMAGE -e OW_WORKSPACE -e OW_TARGET_RESOURCE -e OW_TRIVY_DB_REPOSITORY \
  -e OW_IMAGE -e OW_ENGINES -e OW_SKIP_ENGINES -e OW_SCM_RUN -e OW_SCM_SHA -e OW_TOKEN -e OW_SECRET_SALT

if [ -n "${OW_HUB_CA_FILE:-}" ]; then
  P="$(abspath "$OW_HUB_CA_FILE" OW_HUB_CA_FILE)" || exit 2
  set -- "$@" --mount "type=bind,source=$P,target=/run/overwatch/hub-ca.pem,readonly" \
    -e OW_HUB_CA_FILE=/run/overwatch/hub-ca.pem
fi
if [ -n "${OW_IMAGE_ARCHIVE:-}" ]; then
  P="$(abspath "$OW_IMAGE_ARCHIVE" OW_IMAGE_ARCHIVE)" || exit 2
  set -- "$@" --mount "type=bind,source=$P,target=/run/overwatch/image.tar,readonly" \
    -e OW_IMAGE_ARCHIVE=/run/overwatch/image.tar
fi
if [ -n "${OW_OPENGREP_RULES:-}" ]; then
  P="$(abspath "$OW_OPENGREP_RULES" OW_OPENGREP_RULES)" || exit 2
  set -- "$@" --mount "type=bind,source=$P,target=/run/overwatch/opengrep-rules,readonly" \
    -e OW_OPENGREP_RULES=/run/overwatch/opengrep-rules
fi
if [ -n "${OW_TRIVY_CACHE_DIR:-}" ]; then
  # Read-write: Trivy keeps its scan cache beside the database. The runner's user
  # (uid 10001) must be able to write it.
  P="$(abspath "$OW_TRIVY_CACHE_DIR" OW_TRIVY_CACHE_DIR)" || exit 2
  set -- "$@" --mount "type=bind,source=$P,target=/run/overwatch/trivy-cache" \
    -e OW_TRIVY_CACHE_DIR=/run/overwatch/trivy-cache
fi
if [ -n "${OW_OUT:-}" ]; then
  # Written inside the container, then copied out as this user: no host directory has to
  # be writable by the runner's uid.
  mkdir -p "$OW_OUT" || fail "OW_OUT: cannot create $OW_OUT"
  set -- "$@" -e OW_OUT=/tmp/overwatch-out
fi

set -- "$@" "$IMAGE" \
  --target /src \
  --hub-url "${OW_HUB_URL:-}" \
  --account-id "${OW_ACCOUNT:-}" \
  --fail-on "${OW_FAIL_ON:-none}" \
  --offline="${OW_OFFLINE:-false}"

rc=0
docker "$@" || rc=$?

if [ -n "${OW_OUT:-}" ]; then
  if ! docker cp "$NAME:/tmp/overwatch-out/." "$OW_OUT"; then
    echo "overwatch-scan: the results could not be copied out of the container" >&2
    if [ "$rc" -eq 0 ]; then rc=2; fi
  fi
fi
if ! docker rm -f "$NAME" >/dev/null 2>&1; then
  echo "overwatch-scan: could not remove container $NAME" >&2
fi

case "$rc" in
  0) echo "overwatch-scan: exit 0, complete" >&2 ;;
  1) echo "overwatch-scan: exit 1, findings at or above fail-on" >&2 ;;
  2) echo "overwatch-scan: exit 2, INCOMPLETE: not a pass" >&2 ;;
  *)
    # docker's own failures (125 daemon, 126/127 not runnable, 137 killed): the runner did
    # not finish, which is an incomplete evaluation. Never 0, never 1.
    echo "overwatch-scan: docker exited $rc before the runner finished: INCOMPLETE, not a pass" >&2
    rc=2
    ;;
esac
exit "$rc"
