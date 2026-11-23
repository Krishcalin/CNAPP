#!/usr/bin/env bash
# MonitorCloud pipeline audit (AccuKnox parity P1.7). SHELL-ONLY wrapper + READ-ONLY +
# zero-telemetry:
#   * runs engine/cnapp_pipeline_audit.py from THIS action's own checkout of the MonitorCloud
#     repository over the caller's already-checked-out source — never builds or mutates;
#   * posts, only when hub-url is set, through the SAST action's entrypoint in sarif-file
#     mode, so there is one hardened posting path (https only, no redirects, token never
#     echoed) rather than two;
#   * the PyYAML install is the TOOL's egress (pinned version), not MonitorCloud telemetry.
set -euo pipefail

AUDITOR="${GITHUB_ACTION_PATH}/../../../engine/cnapp_pipeline_audit.py"
if [ ! -f "$AUDITOR" ]; then
  echo "::error::auditor not found at $AUDITOR (use the action from a full MonitorCloud checkout)"; exit 2
fi

case "${OW_FAIL_ON}" in
  CRITICAL|HIGH|MEDIUM|LOW|none) : ;;
  *) echo "::error::fail-on must be CRITICAL, HIGH, MEDIUM, LOW or none"; exit 2 ;;
esac

if ! python3 -c "import yaml" >/dev/null 2>&1; then
  echo "Installing PyYAML ${OW_PYYAML_VERSION}…"
  python3 -m pip install --quiet "pyyaml==${OW_PYYAML_VERSION}"
fi

GATE="${OW_FAIL_ON}"; [ "$GATE" = "none" ] && GATE="CRITICAL"
set +e
python3 "$AUDITOR" "${OW_PATH}" --sarif "${OW_SARIF_OUT}" --fail-on "$GATE"
RC=$?
set -e

if [ -n "${OW_HUB_URL}" ]; then
  OW_SARIF_FILE="${OW_SARIF_OUT}" OW_SCANNER="sast" OW_TARGET="" OW_PATH="${OW_PATH}" \
  OW_SEMGREP_CONFIG="" OW_SEMGREP_VERSION="" \
    bash "${GITHUB_ACTION_PATH}/../overwatch-sast-scan/entrypoint.sh"
fi

# 2 = the audit was incomplete: never a pass, whatever fail-on says.
if [ "$RC" -eq 2 ]; then
  echo "::error::pipeline audit incomplete (a file could not be evaluated) — not a pass"; exit 2
fi
if [ "$RC" -eq 1 ] && [ "${OW_FAIL_ON}" != "none" ]; then
  echo "::error::pipeline audit found issues at or above ${OW_FAIL_ON}"; exit 1
fi
exit 0
