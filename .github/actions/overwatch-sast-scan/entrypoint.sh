#!/usr/bin/env bash
# OverWatch CI/CD SAST scan → hub ingest. SHELL-ONLY (no committed Python under .github/ so the
# repo's zero-telemetry tripwire has nothing to inspect) + READ-ONLY + zero-telemetry:
#   * scans source ALREADY CHECKED OUT — never builds, pushes, or mutates anything;
#   * calls NO cloud/AWS API — owner-binding is done hub-side from the account's stored graph;
#   * posts ONCE to the operator's OWN hub over HTTPS with no redirects (mirrors the hub's SSRF
#     guard); fails closed if the token is empty; never echoes the token.
# The SARIF goes to the hub's ingest endpoint, which auto-detects the SAST lane (CodeQL/Semgrep
# carry no CVE) and binds each finding to the deployed resource. Semgrep's rule fetch is the
# TOOL's egress (documented), not OverWatch telemetry; `sarif-file` skips it entirely.
set -euo pipefail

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

SARIF="$(mktemp)"; BODY="$(mktemp)"; RESP="$(mktemp)"
trap 'rm -f "$SARIF" "$BODY" "$RESP"' EXIT

# Produce the SARIF. A pre-built one (e.g. the GitHub CodeQL action's output) is posted as-is;
# otherwise Semgrep runs locally over the checkout.
if [ -n "${OW_SARIF_FILE}" ]; then
  if [ ! -f "${OW_SARIF_FILE}" ]; then
    echo "::error::sarif-file ${OW_SARIF_FILE} not found"; exit 1
  fi
  cp "${OW_SARIF_FILE}" "$SARIF"
else
  case "${OW_SCANNER}" in
    semgrep) : ;;
    codeql) echo "::error::scanner=codeql requires sarif-file (run github/codeql-action first)"; exit 1 ;;
    *) echo "::error::unknown scanner ${OW_SCANNER} (semgrep|codeql)"; exit 1 ;;
  esac
  if ! command -v semgrep >/dev/null 2>&1; then
    echo "Installing Semgrep v${OW_SEMGREP_VERSION}…"
    python3 -m pip install --quiet "semgrep==${OW_SEMGREP_VERSION}"
  fi
  # --error would fail the step on findings; we post them instead, so the gate is the hub's.
  semgrep scan --quiet --config "${OW_SEMGREP_CONFIG}" --sarif --output "$SARIF" "${OW_PATH}" || true
  if [ ! -s "$SARIF" ]; then
    echo "::error::semgrep produced no SARIF output"; exit 1
  fi
fi

# Assemble the ingest envelope { doc, source_tool, target_resource }. source_tool is advisory;
# the hub re-derives the real tool from the SARIF driver name.
TOOL="${OW_SCANNER}"; [ -n "${OW_SARIF_FILE}" ] && TOOL="sast"
# P1.8: name the code this SARIF scanned (repository + commit, from the variables GitHub
# sets), so the hub can trace a finding to the image built from that commit and verify a
# fix by a later clean scan. Sent only when the SARIF carries no versionControlProvenance
# of its own (CodeQL's does): the hub refuses two answers that disagree.
REPO_URI=""
if [ -n "${GITHUB_SERVER_URL:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then
  REPO_URI="${GITHUB_SERVER_URL%/}/${GITHUB_REPOSITORY}"
fi
COMMIT="${GITHUB_SHA:-}"
if command -v jq >/dev/null 2>&1; then
  # The provenance-adding filter first; should it fail for any reason, the plain envelope
  # (what this action always posted) rather than a failed step.
  if ! jq -n --slurpfile doc "$SARIF" --arg tool "$TOOL" --arg tr "$OW_TARGET" \
      --arg repo "$REPO_URI" --arg commit "$COMMIT" \
      '($doc[0]) as $d
       | ([$d.runs[]? | .versionControlProvenance // empty] | length == 0) as $none
       | {doc: $d, source_tool: $tool, target_resource: (if $tr == "" then null else $tr end)}
         + (if $none and $repo != "" then {source_repo: $repo} else {} end)
         + (if $none and $repo != "" and $commit != "" then {source_commit: $commit} else {} end)' \
      > "$BODY" 2>/dev/null; then
    jq -n --slurpfile doc "$SARIF" --arg tool "$TOOL" --arg tr "$OW_TARGET" \
      '{doc: $doc[0], source_tool: $tool, target_resource: (if $tr == "" then null else $tr end)}' > "$BODY"
  fi
else
  # Without jq the SARIF cannot be inspected, so no provenance is added: the scan is
  # recorded without a repository rather than with one that might disagree with its own.
  { printf '{"doc":'; cat "$SARIF"; printf ',"source_tool":"%s","target_resource":' "$TOOL"; \
    if [ -z "$OW_TARGET" ]; then printf 'null'; else printf '"%s"' "$OW_TARGET"; fi; \
    printf '}'; } > "$BODY"
fi

# POST once — https only, NO redirects (a redirect could exfiltrate the bearer token).
HDRS=(-H "Authorization: Bearer ${OW_TOKEN}" -H "Content-Type: application/json")
if [ -n "${OW_WORKSPACE}" ]; then HDRS+=(-H "X-Workspace-Id: ${OW_WORKSPACE}"); fi
HTTP_CODE="$(curl -sS --proto '=https' --max-redirs 0 -o "$RESP" -w '%{http_code}' \
  "${HDRS[@]}" -X POST "${OW_HUB_URL%/}/api/accounts/${OW_ACCOUNT}/ingest" --data @"$BODY")"

cat "$RESP"; echo
if [ "$HTTP_CODE" -ge 200 ] && [ "$HTTP_CODE" -lt 300 ]; then
  echo "OverWatch SAST ingest OK (HTTP ${HTTP_CODE})"
else
  echo "::error::OverWatch SAST ingest failed (HTTP ${HTTP_CODE})"; exit 1
fi
