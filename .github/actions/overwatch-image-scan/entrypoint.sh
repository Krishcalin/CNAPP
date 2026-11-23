#!/usr/bin/env bash
# MonitorCloud CI/CD image scan → hub ingest. SHELL-ONLY (no committed Python under .github/
# so the repo's zero-telemetry tripwire has nothing to inspect) + READ-ONLY + zero-telemetry:
#   * scans an ALREADY-BUILT image — never builds, pushes, or mutates anything;
#   * calls NO cloud/AWS API — owner-binding is done hub-side from the account's stored graph;
#   * posts ONCE to the operator's OWN hub over HTTPS with no redirects (mirrors the hub's
#     SSRF guard); fails closed if the token is empty; never echoes the token;
#   * the bearer token goes to curl in a 0600 header file (`-H @file`), never on curl's
#     command line, where every process on a shared runner could read it.
# Trivy's own vuln-DB fetch is the TOOL's egress (documented + `offline`-suppressible), not
# MonitorCloud's telemetry. For the full scanner set (SAST, secrets, IaC, SBOM, image), use
# .github/actions/overwatch-scan, which runs the overwatch-scan runner image.
set -Eeuo pipefail

# D5: anything that stops the scan or its delivery is exit 2 (incomplete), never 1, which
# reads as "blocked by a finding", and never 0. The ERR trap covers what the explicit checks
# do not: under `set -e` an unexpected failure (jq on a bad policy, tar, mktemp) would end
# the step with that command's own status, usually 1. Only the gate's verdict exits 1.
fail() {
  echo "::error::$*"
  exit 2
}
trap 'echo "::error::the image scan stopped unexpectedly (line $LINENO): incomplete, not a pass"; exit 2' ERR
OW_TARGET="${OW_TARGET:-}"

[ -n "${OW_IMAGE:-}" ] || fail "image input required"
[ -n "${OW_ACCOUNT:-}" ] || fail "account-id input required"
[ -n "${OW_HUB_URL:-}" ] || fail "hub-url input required"
[ -n "${OW_TOKEN:-}" ] || fail "token input required (fail closed)"

if ! printf '%s' "$OW_ACCOUNT" | grep -Eq '^[0-9]{12}$'; then
  fail "account-id must be exactly 12 digits"
fi
case "$OW_HUB_URL" in
  https://*) : ;;
  *) fail "hub-url must be https://" ;;
esac
# Printable, no whitespace: nothing in either value can split a header line.
if ! [[ "$OW_TOKEN" =~ ^[!-~]{8,4096}$ ]]; then
  fail "the token is malformed (printable characters, no whitespace)"
fi
OW_WORKSPACE="${OW_WORKSPACE:-}"
if [ -n "$OW_WORKSPACE" ] && ! [[ "$OW_WORKSPACE" =~ ^[A-Za-z0-9._:-]{1,128}$ ]]; then
  fail "workspace-id must be 1-128 characters of [A-Za-z0-9._:-]"
fi

# Install Trivy (single static binary) if it isn't already available — from the release
# TARBALL at a pinned version, verified against a sha256 the workflow pins, never by piping
# a script from a moving branch into sh (review R-89: that ran whatever `main` held at the
# time, with the runner's token and the hub's bearer token in the environment).
# FAIL CLOSED: no checksum, a malformed one, or a mismatch refuses to install, and nothing
# from the download is executed or kept.
if ! command -v trivy >/dev/null 2>&1; then
  OW_TRIVY_VERSION="${OW_TRIVY_VERSION:-}"; OW_TRIVY_SHA256="${OW_TRIVY_SHA256:-}"
  if ! printf '%s' "$OW_TRIVY_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
    fail "trivy-version must be an exact release (e.g. 0.58.1), not '${OW_TRIVY_VERSION}'"
  fi
  OW_TRIVY_SHA256="$(printf '%s' "$OW_TRIVY_SHA256" | tr '[:upper:]' '[:lower:]')"
  if ! printf '%s' "$OW_TRIVY_SHA256" | grep -Eq '^[0-9a-f]{64}$'; then
    fail "Trivy is not on PATH and trivy-sha256 is not set. Pin the sha256 of" \
         "the release tarball for this runner (from trivy_${OW_TRIVY_VERSION}_checksums.txt" \
         "on the v${OW_TRIVY_VERSION} release), or install Trivy before this step. Refusing" \
         "to install an unverified binary."
  fi
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64)                TRIVY_PLATFORM="Linux-64bit" ;;
    Linux/aarch64|Linux/arm64)   TRIVY_PLATFORM="Linux-ARM64" ;;
    Darwin/x86_64)               TRIVY_PLATFORM="macOS-64bit" ;;
    Darwin/arm64)                TRIVY_PLATFORM="macOS-ARM64" ;;
    *) fail "no Trivy release tarball for $(uname -s)/$(uname -m)" ;;
  esac
  TRIVY_TGZ_NAME="trivy_${OW_TRIVY_VERSION}_${TRIVY_PLATFORM}.tar.gz"
  TRIVY_DIR="$(mktemp -d)"
  echo "Installing Trivy v${OW_TRIVY_VERSION} (${TRIVY_TGZ_NAME}, sha256-pinned)…"
  # GitHub serves release assets through one redirect to its asset host: redirects stay
  # https-only and bounded, and the pinned checksum is what makes the bytes trustworthy.
  if ! curl -sSfL --proto '=https' --proto-redir '=https' --max-redirs 3 \
    -o "${TRIVY_DIR}/${TRIVY_TGZ_NAME}" \
    "https://github.com/aquasecurity/trivy/releases/download/v${OW_TRIVY_VERSION}/${TRIVY_TGZ_NAME}"; then
    rm -rf "$TRIVY_DIR"; fail "could not download ${TRIVY_TGZ_NAME}"
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    TRIVY_GOT="$(sha256sum "${TRIVY_DIR}/${TRIVY_TGZ_NAME}" | cut -d' ' -f1)"
  elif command -v shasum >/dev/null 2>&1; then
    TRIVY_GOT="$(shasum -a 256 "${TRIVY_DIR}/${TRIVY_TGZ_NAME}" | cut -d' ' -f1)"
  else
    rm -rf "$TRIVY_DIR"; fail "no sha256sum/shasum to verify Trivy with"
  fi
  if [ "$TRIVY_GOT" != "$OW_TRIVY_SHA256" ]; then
    rm -rf "$TRIVY_DIR"
    fail "Trivy tarball checksum MISMATCH (expected ${OW_TRIVY_SHA256}, got ${TRIVY_GOT}); refusing to install"
  fi
  tar -xzf "${TRIVY_DIR}/${TRIVY_TGZ_NAME}" -C "$TRIVY_DIR" trivy
  chmod 0755 "${TRIVY_DIR}/trivy"
  export PATH="${TRIVY_DIR}:${PATH}"
fi

# Scan the already-built image → one CycloneDX doc (components + Trivy's CVEs). Posted to
# the inventory lane, the hub owns the SBOM snapshot AND re-derives its own reachable CVEs.
umask 077
SBOM="$(mktemp)"; BODY="$(mktemp)"; RESP="$(mktemp)"; HDR="$(mktemp)"
trap 'rm -f "$SBOM" "$BODY" "$RESP" "$HDR"; rm -rf "${TRIVY_DIR:-}"' EXIT
TRIVY_ARGS=(image --quiet --format cyclonedx --scanners vuln,license --output "$SBOM")
if [ "${OW_OFFLINE:-false}" = "true" ]; then
  TRIVY_ARGS+=(--skip-db-update --skip-java-db-update --offline-scan)
fi
# A Trivy failure is an incomplete scan (2). Under `set -e` it used to end the step with
# Trivy's own status, 1, which reads as "blocked by a finding".
if ! trivy "${TRIVY_ARGS[@]}" "$OW_IMAGE"; then
  fail "Trivy did not complete the scan of ${OW_IMAGE}: incomplete, not a pass"
fi

# Gate inputs (default under `set -u`). A non-empty OW_FAIL_ON turns ingest into a GATE.
OW_FAIL_ON="${OW_FAIL_ON:-}"; OW_ENVIRONMENT="${OW_ENVIRONMENT:-production}"
OW_POLICY="${OW_POLICY:-}"; OW_BG_ACTOR="${OW_BG_ACTOR:-}"; OW_BG_REASON="${OW_BG_REASON:-}"
OW_BG_HOURS="${OW_BG_HOURS:-}"; OW_BG_TICKET="${OW_BG_TICKET:-}"
GATE=false; [ -n "$OW_FAIL_ON" ] && GATE=true

if [ "$GATE" = false ]; then
  # ── ingest-only (fire-and-forget): the hub owns the SBOM; drift shows up next look ──
  ROUTE="ingest"
  if command -v jq >/dev/null 2>&1; then
    jq -n --slurpfile doc "$SBOM" --arg tr "$OW_TARGET" \
      '{doc: $doc[0], source_tool: "trivy", target_resource: (if $tr == "" then null else $tr end)}' > "$BODY"
  else
    { printf '{"doc":'; cat "$SBOM"; printf ',"source_tool":"trivy","target_resource":'; \
      if [ -z "$OW_TARGET" ]; then printf 'null'; else printf '"%s"' "$OW_TARGET"; fi; \
      printf '}'; } > "$BODY"
  fi
else
  # ── GATE: ingest + decide. The hub returns a verdict; we exit on its exit_code. ──
  ROUTE="ingest/gate"
  command -v jq >/dev/null 2>&1 || fail "the image-assurance gate (fail-on) needs jq"
  FAIL_ON="$(printf '%s' "$OW_FAIL_ON" | tr '[:lower:]' '[:upper:]')"
  if [ -n "$OW_POLICY" ]; then POLICY="$OW_POLICY"; else POLICY="{\"fail_on\":\"${FAIL_ON}\"}"; fi
  BG='null'
  if [ -n "$OW_BG_ACTOR" ]; then
    EXP=$(( $(date +%s) + ${OW_BG_HOURS:-0} * 3600 ))
    BG="$(jq -n --arg a "$OW_BG_ACTOR" --arg j "$OW_BG_REASON" --argjson e "$EXP" --arg t "$OW_BG_TICKET" \
      '{actor:$a, justification:$j, expires_epoch:$e, ticket:$t}')"
  fi
  jq -n --slurpfile doc "$SBOM" --arg tr "$OW_TARGET" --arg env "$OW_ENVIRONMENT" \
    --argjson policy "$POLICY" --argjson bg "$BG" \
    '{doc: $doc[0], source_tool: "trivy",
      target_resource: (if $tr == "" then null else $tr end),
      environment: $env, policy: $policy, break_glass: $bg}' > "$BODY"
fi

# POST once — https only, NO redirects (a redirect could exfiltrate the bearer token). The
# token is in a 0600 header file curl reads with -H @file; printf is a shell builtin, so the
# token is in no process's argv at any point. A transport failure (DNS, TLS, refused) is
# recorded as HTTP 000.
printf 'Authorization: Bearer %s\n' "$OW_TOKEN" > "$HDR"
if [ -n "$OW_WORKSPACE" ]; then printf 'X-Workspace-Id: %s\n' "$OW_WORKSPACE" >> "$HDR"; fi
HTTP_CODE="$(curl -sS --proto '=https' --max-redirs 0 -o "$RESP" -w '%{http_code}' \
  -H @"$HDR" -H "Content-Type: application/json" \
  -X POST "${OW_HUB_URL%/}/api/accounts/${OW_ACCOUNT}/${ROUTE}" --data @"$BODY")" || HTTP_CODE="000"

cat "$RESP"; echo
if [ "$HTTP_CODE" -lt 200 ] || [ "$HTTP_CODE" -ge 300 ]; then
  fail "MonitorCloud ${ROUTE} call failed (HTTP ${HTTP_CODE}): not delivered, which is not a pass"
fi

if [ "$GATE" = false ]; then
  echo "MonitorCloud ingest OK (HTTP ${HTTP_CODE})"; exit 0
fi

# Gate: the deploy decision is the verdict's exit_code (0 pass / 1 blocked / 2 unverified).
GATE_EXIT="$(jq -r '.exit_code // empty' "$RESP")"
HEADLINE="$(jq -r '.verdict.headline // "no verdict in response"' "$RESP")"
case "$GATE_EXIT" in
  0) echo "::notice::MonitorCloud image gate PASSED — ${HEADLINE}"; exit 0 ;;
  1) echo "::error::MonitorCloud image gate BLOCKED — ${HEADLINE}"; exit 1 ;;
  2) echo "::warning::MonitorCloud image gate UNVERIFIED — ${HEADLINE}"; exit 2 ;;
  *) fail "MonitorCloud image gate returned no usable exit_code: unverified, not a pass" ;;
esac
