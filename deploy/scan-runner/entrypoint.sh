#!/bin/sh
# overwatch-scan entrypoint: hand straight to the orchestrator.
#   * umask 077 so every intermediate report the engines write is private to this user;
#   * python3 -I (isolated mode) so nothing in the scanned tree — a planted json.py, a
#     PYTHONPATH from the CI environment — is ever imported by the runner itself;
#   * exec, so the orchestrator's exit code IS the container's (0 complete and clean,
#     1 findings at or above --fail-on, 2 incomplete: never a pass).
umask 077
exec python3 -I /opt/overwatch/cnapp_scan_runner.py "$@"
