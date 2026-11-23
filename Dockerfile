# MonitorCloud hosted hub — offline / air-gap-installable, multi-stage, non-root.
#
# On a CONNECTED build host, first populate ./wheelhouse and build the SPA:
#     scripts/build_offline_bundle.sh
# then build (the runtime install uses --no-index => ZERO network at build time):
#     docker build -t overwatch-hub .
#
# The image reaches AWS via VPC endpoints only; no telemetry, no internet fetch. See
# NETWORK.md and docs/AIRGAP_RUNBOOK.md.

# ---- stage 1: install the pinned wheels from the offline wheelhouse (no network) ----
FROM python:3.12-slim AS deps
WORKDIR /app
COPY requirements.txt ./
COPY wheelhouse/ ./wheelhouse/
RUN pip install --no-cache-dir --no-index --find-links=./wheelhouse -r requirements.txt

# ---- stage 2: minimal non-root runtime ----
FROM python:3.12-slim AS runtime
# python:3.12-slim ships libsqlite3 >= 3.24, satisfying the ON CONFLICT floor the backend
# pre-flights (cnapp_backend.py). Verify in the runbook smoke test.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    CNAPP_DB_URL=sqlite:////data/overwatch.db \
    CNAPP_STATIC_DIR=/app/frontend/dist
WORKDIR /app
COPY --from=deps /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=deps /usr/local/bin /usr/local/bin
# application code + compliance crosswalk data + the prebuilt SPA (dist is INCLUDED in the
# build context via .dockerignore even though it is git-ignored)
# The layers. engine/ scans, providers/ holds the per-cloud plugins, hub/ serves,
# store/ persists; store is
# imported by both and imports neither. Formerly 109 modules flat in the root.
COPY engine/ ./engine/
COPY providers/ ./providers/
COPY hub/ ./hub/
COPY store/ ./store/
COPY compliance/ ./compliance/
# MITRE ATT&CK / D3FEND crosswalk maps (engine/aws_mitre.py loads these at runtime;
# bundled, never fetched — the air-gap wedge).
COPY mitre/ ./mitre/
# The prebuilt SPA. It MUST have been built with VITE_DATA_SOURCE=live:
# frontend/src/api/client.ts defaults to 'sample', and a sample bundle has the
# sign-in, user-menu and logout code tree-shaken out entirely — the image would
# serve static fixtures and never ask who anyone is.
# scripts/build_offline_bundle.sh does this for you.
COPY frontend/dist/ ./frontend/dist/
# non-root user + a writable /data for the sqlite file and the mounted vuln bundle
RUN useradd -r -u 10001 overwatch && mkdir -p /data && chown -R overwatch:overwatch /data /app
USER overwatch
EXPOSE 8080
# Factory entrypoint: no module-level app => no import-time disk side effect.
#
# create_app SELECTS the auth provider from CNAPP_AUTH_MODE (local | idp) and
# REFUSES TO START when it is unset. This used to be create_app_from_env, whose
# current_principal defaults to None => every route 403: correct, but
# indistinguishable from a broken deployment, and discoverable only by reading
# the source. Neither underlying factory changed.
#
# Required at run time:
#   CNAPP_AUTH_MODE=local|idp
#   CNAPP_DB_URL=postgresql://...        (defaults to a sqlite file under /data)
#   CNAPP_SECRETS_BACKEND=aws-secrets-manager   without it, onboarding and every
#                                        connector REFUSE (never plaintext)
#   CNAPP_COOKIE_SECURE=always           when TLS terminates at a proxy, which the
#                                        app cannot see -- see cnapp_authn_api
CMD ["uvicorn", "hub.cnapp_server:create_app", "--factory", \
     "--host", "0.0.0.0", "--port", "8080"]
