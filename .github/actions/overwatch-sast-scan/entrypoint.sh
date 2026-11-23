#!/usr/bin/env bash
# MonitorCloud SARIF -> hub ingest. SHELL-ONLY (no committed Python under .github/, so the
# repo's zero-telemetry tripwire has nothing to inspect) + READ-ONLY + zero-telemetry.
#
# THIS ACTION NO LONGER RUNS A SCANNER. Its default was Semgrep with the registry ruleset
# p/security-audit, and Semgrep's registry rules are licensed under the Semgrep Rules
# License, which forbids offering them as part of a product: MonitorCloud must neither ship
# them nor default to them (docs/SCAN_RUNNER_LICENSES.md). For SAST, use
# .github/actions/overwatch-scan, which runs the overwatch-scan runner: Opengrep with
# MonitorCloud-authored rules, plus Gitleaks, Trivy, Syft, Checkov and the pipeline auditor.
# What this action still does is post a SARIF file that already exists (CodeQL's, the
# pipeline auditor's, or your own Semgrep run under your own licence terms) to the
# operator's OWN hub:
#   * calls NO cloud API; owner-binding is done hub-side from the account's stored graph;
#   * posts ONCE over HTTPS with no redirects (mirrors the hub's SSRF guard);
#   * the bearer token is written to a 0600 header file and handed to curl as `-H @file`,
#     never on curl's command line, where every process on a shared runner could read it;
#   * exit codes follow D5: 0 delivered, 2 not delivered or misconfigured. Never a silent
#     pass.
set -Eeuo pipefail

fail() {
  echo "::error::$*"
  exit 2
}
# Under `set -e` an unexpected failure (jq on a SARIF that is not JSON, mktemp) would end the
# step with that command's own status; this action has no exit 1 at all.
trap 'echo "::error::the SARIF post stopped unexpectedly (line $LINENO): not delivered, not a pass"; exit 2' ERR

if [ -z "${OW_SARIF_FILE:-}" ]; then
  if [ "${OW_SCANNER:-}" = "semgrep" ]; then
    fail "overwatch-sast-scan no longer runs Semgrep: its registry rules (p/security-audit)" \
         "are licensed under the Semgrep Rules License, which forbids shipping them in a" \
         "product. Use .github/actions/overwatch-scan (Opengrep with MonitorCloud-authored rules)," \
         "or run your own scanner and pass its output as sarif-file."
  fi
  fail "overwatch-sast-scan posts an existing SARIF file: set sarif-file, or use" \
       ".github/actions/overwatch-scan to run the scanners."
fi
[ -f "${OW_SARIF_FILE}" ] || fail "sarif-file ${OW_SARIF_FILE} not found"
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

umask 077
HDR="$(mktemp)"; BODY="$(mktemp)"; RESP="$(mktemp)"
trap 'rm -f "$HDR" "$BODY" "$RESP"' EXIT
# printf is a shell builtin: the token is written without appearing in any process's argv.
printf 'Authorization: Bearer %s\n' "$OW_TOKEN" > "$HDR"
if [ -n "$OW_WORKSPACE" ]; then printf 'X-Workspace-Id: %s\n' "$OW_WORKSPACE" >> "$HDR"; fi

# The ingest envelope { doc, source_tool, target_resource }. source_tool is advisory; the
# hub re-derives the real tool from the SARIF driver name.
TOOL="${OW_SCANNER:-}"; [ -n "$TOOL" ] || TOOL="sast"
OW_TARGET="${OW_TARGET:-}"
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
  if ! jq -n --slurpfile doc "$OW_SARIF_FILE" --arg tool "$TOOL" --arg tr "$OW_TARGET" \
      --arg repo "$REPO_URI" --arg commit "$COMMIT" \
      '($doc[0]) as $d
       | ([$d.runs[]? | .versionControlProvenance // empty] | length == 0) as $none
       | {doc: $d, source_tool: $tool, target_resource: (if $tr == "" then null else $tr end)}
         + (if $none and $repo != "" then {source_repo: $repo} else {} end)
         + (if $none and $repo != "" and $commit != "" then {source_commit: $commit} else {} end)' \
      > "$BODY" 2>/dev/null; then
    jq -n --slurpfile doc "$OW_SARIF_FILE" --arg tool "$TOOL" --arg tr "$OW_TARGET" \
      '{doc: $doc[0], source_tool: $tool, target_resource: (if $tr == "" then null else $tr end)}' > "$BODY"
  fi
else
  # Without jq the SARIF cannot be inspected, so no provenance is added: the scan is
  # recorded without a repository rather than with one that might disagree with its own.
  { printf '{"doc":'; cat "$OW_SARIF_FILE"; printf ',"source_tool":"%s","target_resource":' "$TOOL"; \
    if [ -z "$OW_TARGET" ]; then printf 'null'; else printf '"%s"' "$OW_TARGET"; fi; \
    printf '}'; } > "$BODY"
fi

# POST once: https only, NO redirects (a redirect could carry the bearer token elsewhere).
# A transport failure (DNS, TLS, refused) is recorded as HTTP 000 and fails below with 2.
HTTP_CODE="$(curl -sS --proto '=https' --max-redirs 0 -o "$RESP" -w '%{http_code}' \
  -H @"$HDR" -H "Content-Type: application/json" \
  -X POST "${OW_HUB_URL%/}/api/accounts/${OW_ACCOUNT}/ingest" --data @"$BODY")" || HTTP_CODE="000"

cat "$RESP"; echo
if [ "$HTTP_CODE" -ge 200 ] && [ "$HTTP_CODE" -lt 300 ]; then
  echo "MonitorCloud SARIF ingest OK (HTTP ${HTTP_CODE})"
else
  fail "MonitorCloud SARIF ingest failed (HTTP ${HTTP_CODE}): not delivered, which is not a pass"
fi
