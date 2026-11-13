#!/usr/bin/env bash
# Pre-fetch every pinned engine artefact into a directory, so the overwatch-scan image can
# then be built with NO network (build.sh --offline). Run on a CONNECTED host; carry the
# directory (and, with --save-base, the base image tarball) across the air gap.
#
#   deploy/scan-runner/fetch_artefacts.sh [DIR] [--save-base]
#
# DIR defaults to deploy/scan-runner/artefacts. Every file is checked against the sha256
# in engines.lock BEFORE it is moved into DIR; a mismatch deletes the download and exits
# non-zero. Nothing downloaded is executed here, and nothing is piped into a shell
# (review R-89).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${HERE}/artefacts"
SAVE_BASE=false
for a in "$@"; do
  case "$a" in
    --save-base) SAVE_BASE=true ;;
    -*) echo "unknown option $a" >&2; exit 2 ;;
    *) OUT="$a" ;;
  esac
done
mkdir -p "$OUT"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

while read -r name version kind sha file url; do
  case "$name" in ''|'#'*) continue ;; esac
  if [ -f "${OUT}/${file}" ] && [ "$(sha256_of "${OUT}/${file}")" = "$sha" ]; then
    echo "ok (cached)  ${name} ${version}"; continue
  fi
  case "$url" in https://*) : ;; *) echo "!! ${name}: refusing a non-https URL" >&2; exit 1 ;; esac
  echo "fetch        ${name} ${version}  ${file}"
  # GitHub release assets redirect once to their object store: redirects stay https-only
  # and bounded; the pinned sha256 is what makes the bytes trustworthy.
  curl -sSfL --proto '=https' --proto-redir '=https' --max-redirs 5 --retry 2 \
       -o "${TMP}/${file}" "$url"
  got="$(sha256_of "${TMP}/${file}")"
  if [ "$got" != "$sha" ]; then
    rm -f "${TMP}/${file}"
    echo "!! ${name} ${version}: sha256 MISMATCH (expected ${sha}, got ${got}); refusing" >&2
    exit 1
  fi
  mv "${TMP}/${file}" "${OUT}/${file}"
done < "${HERE}/engines.lock"

if [ "$SAVE_BASE" = true ]; then
  BASE="$(grep -m1 -E '^ARG BASE_IMAGE=' "${HERE}/Dockerfile" | cut -d= -f2-)"
  echo "save base    ${BASE}"
  docker pull "$BASE"
  docker save "$BASE" -o "${OUT}/base-image.tar"
fi
echo ">> artefacts verified in ${OUT}"
