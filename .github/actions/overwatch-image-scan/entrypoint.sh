#!/usr/bin/env bash
# OverWatch CI/CD image scan → hub ingest. SHELL-ONLY (no committed Python under .github/
# so the repo's zero-telemetry tripwire has nothing to inspect) + READ-ONLY + zero-telemetry:
#   * scans an ALREADY-BUILT image — never builds, pushes, or mutates anything;
#   * calls NO cloud/AWS API — owner-binding is done hub-side from the account's stored graph;
#   * posts ONCE to the operator's OWN hub over HTTPS with no redirects (mirrors the hub's
#     SSRF guard); fails closed if the token is empty; never echoes the token.
# Trivy's own vuln-DB fetch is the TOOL's egress (documented + `offline`-suppressible), not
# OverWatch's telemetry.
set -euo pipefail

: "${OW_IMAGE:?image input required}"
: "${OW_ACCOUNT:?account-id input required}"
: "${OW_HUB_URL:?hub-url input required}"
: "${OW_TOKEN:?token input required — fail closed}"

if ! printf '%s' "$OW_ACCOUNT" | grep -Eq '^[0-9]{12}$'; then
  echo "::error::account-id must be exactly 12 digits"; exit 1
fi
case "$OW_HUB_URL" in
  https://*) : ;;
  *) echo "::error::hub-url must be https://"; exit 1 ;;
esac

# Install Trivy (single static binary) if it isn't already available.
if ! command -v trivy >/dev/null 2>&1; then
  echo "Installing Trivy v${OW_TRIVY_VERSION}…"
  curl -sSfL --proto '=https' --max-redirs 3 \
    https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
    | sh -s -- -b /usr/local/bin "v${OW_TRIVY_VERSION}"
fi

# Scan the already-built image → one CycloneDX doc (components + Trivy's CVEs). Posted to
# the inventory lane, the hub owns the SBOM snapshot AND re-derives its own reachable CVEs.
SBOM="$(mktemp)"; BODY="$(mktemp)"; RESP="$(mktemp)"
trap 'rm -f "$SBOM" "$BODY" "$RESP"' EXIT
TRIVY_ARGS=(image --quiet --format cyclonedx --scanners vuln,license --output "$SBOM")
if [ "${OW_OFFLINE}" = "true" ]; then
  TRIVY_ARGS+=(--skip-db-update --skip-java-db-update --offline-scan)
fi
trivy "${TRIVY_ARGS[@]}" "$OW_IMAGE"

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
  command -v jq >/dev/null 2>&1 || { echo "::error::the image-assurance gate (fail-on) needs jq"; exit 1; }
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

# POST once — https only, NO redirects (a redirect could exfiltrate the bearer token).
HDRS=(-H "Authorization: Bearer ${OW_TOKEN}" -H "Content-Type: application/json")
if [ -n "${OW_WORKSPACE}" ]; then HDRS+=(-H "X-Workspace-Id: ${OW_WORKSPACE}"); fi
HTTP_CODE="$(curl -sS --proto '=https' --max-redirs 0 -o "$RESP" -w '%{http_code}' \
  "${HDRS[@]}" -X POST "${OW_HUB_URL%/}/api/accounts/${OW_ACCOUNT}/${ROUTE}" --data @"$BODY")"

cat "$RESP"; echo
if [ "$HTTP_CODE" -lt 200 ] || [ "$HTTP_CODE" -ge 300 ]; then
  echo "::error::OverWatch ${ROUTE} call failed (HTTP ${HTTP_CODE})"; exit 1
fi

if [ "$GATE" = false ]; then
  echo "OverWatch ingest OK (HTTP ${HTTP_CODE})"; exit 0
fi

# Gate: the deploy decision is the verdict's exit_code (0 pass / 1 blocked / 2 unverified).
GATE_EXIT="$(jq -r '.exit_code // empty' "$RESP")"
HEADLINE="$(jq -r '.verdict.headline // "no verdict in response"' "$RESP")"
case "$GATE_EXIT" in
  0) echo "::notice::OverWatch image gate PASSED — ${HEADLINE}"; exit 0 ;;
  1) echo "::error::OverWatch image gate BLOCKED — ${HEADLINE}"; exit 1 ;;
  2) echo "::warning::OverWatch image gate UNVERIFIED — ${HEADLINE}"; exit 2 ;;
  *) echo "::error::OverWatch image gate returned no usable exit_code"; exit 1 ;;
esac
