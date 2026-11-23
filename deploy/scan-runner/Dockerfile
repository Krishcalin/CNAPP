# overwatch-scan — the Plane B scan runner (AccuKnox parity P1.1 / P1.4).
#
# A container the CUSTOMER runs (in CI, or as a scheduled job) over source they already
# hold. It runs pinned open-source engines, normalises their output to SARIF 2.1.0 and
# CycloneDX, and posts each document once, inbound, to the operator's own MonitorCloud hub
# (/api/accounts/{id}/ingest, the `ingest` RBAC tier). The hub gains no egress.
#
# Build it with build.sh, never `docker build` on this directory by hand: build.sh stages
# the context (this file, engines.lock, the verified artefacts, the rules and the three
# MonitorCloud Python files) and, with --offline, builds with --network=none.
#
#   deploy/scan-runner/fetch_artefacts.sh            # connected host: download + verify
#   deploy/scan-runner/build.sh [--offline] [tag]    # no network needed for the engines
#
# NOTHING IS DOWNLOADED HERE. Every engine arrives in the build context as a file whose
# sha256 is pinned in engines.lock, and is verified again below BEFORE it is unpacked or
# made executable. There is no `curl | sh`, no package-manager install and no pip index.
#
# The base image is pinned by digest (the multi-arch index). No `# syntax=` directive on
# purpose: that line makes BuildKit fetch a frontend image, which an offline build cannot.
ARG BASE_IMAGE=python:3.12-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b

# ---- stage 1: verify every pinned artefact, then unpack the binaries ----
FROM ${BASE_IMAGE} AS engines
WORKDIR /in
COPY engines.lock ./engines.lock
COPY artefacts/ ./artefacts/
RUN set -eu; \
    grep -Ev '^[[:space:]]*(#|$)' engines.lock \
      | awk '{ printf "%s  artefacts/%s\n", $4, $5 }' > SHA256SUMS; \
    test -s SHA256SUMS; \
    sha256sum --check --strict SHA256SUMS
RUN set -eu; \
    mkdir -p /out/bin /out/licenses /out/wheels; \
    tar -xzf artefacts/gitleaks_8.30.1_linux_x64.tar.gz -C /tmp gitleaks LICENSE; \
    mv /tmp/gitleaks /out/bin/gitleaks; mv /tmp/LICENSE /out/licenses/gitleaks-LICENSE; \
    tar -xzf artefacts/trivy_0.76.1_Linux-64bit.tar.gz -C /tmp trivy LICENSE; \
    mv /tmp/trivy /out/bin/trivy; mv /tmp/LICENSE /out/licenses/trivy-LICENSE; \
    tar -xzf artefacts/syft_1.55.0_linux_amd64.tar.gz -C /tmp syft LICENSE; \
    mv /tmp/syft /out/bin/syft; mv /tmp/LICENSE /out/licenses/syft-LICENSE; \
    cp artefacts/opengrep_manylinux_x86 /out/bin/opengrep; \
    python3 -I -c "import zipfile; zipfile.ZipFile('artefacts/checkov_linux_X86_64.zip').extract('dist/checkov', '/tmp/ck')"; \
    mv /tmp/ck/dist/checkov /out/bin/checkov; \
    cp artefacts/opengrep-LICENSE artefacts/checkov-LICENSE artefacts/pyyaml-LICENSE /out/licenses/; \
    cp artefacts/pyyaml-6.0.3-*.whl /out/wheels/; \
    chmod 0755 /out/bin/*

# ---- stage 2: the runtime ----
FROM ${BASE_IMAGE} AS runtime
LABEL org.opencontainers.image.title="overwatch-scan" \
      org.opencontainers.image.description="MonitorCloud Plane B scan runner: pinned OSS engines, normalised SARIF/CycloneDX, posted inbound to your own hub" \
      org.opencontainers.image.licenses="GPL-3.0-only"
COPY --from=engines /out/bin/ /usr/local/bin/
COPY --from=engines /out/licenses/ /usr/share/doc/overwatch-scan/licenses/
COPY --from=engines /out/wheels/ /tmp/wheels/
# PyYAML for the pipeline auditor: the pinned wheel, no index, no dependencies.
RUN python3 -m pip install --no-cache-dir --no-index --no-deps /tmp/wheels/*.whl \
 && rm -rf /tmp/wheels
COPY overwatch/ /opt/overwatch/
COPY rules/ /opt/overwatch/rules/
# The runner stamps each document with the pinned engine version read from here.
COPY engines.lock /opt/overwatch/engines.lock
COPY licenses/ /usr/share/doc/overwatch-scan/
COPY entrypoint.sh /usr/local/bin/overwatch-scan
# Every engine's own phone-home switched off by default (see NETWORK.md, Plane B):
#   Syft's update check, Checkov's PyPI update check and its platform mapping download,
#   Trivy's version check and telemetry. The runner passes the matching flags as well.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    CKV_SKIP_PACKAGE_UPDATE_CHECK=true \
    BC_SKIP_MAPPING=TRUE \
    TRIVY_SKIP_VERSION_CHECK=true \
    TRIVY_DISABLE_TELEMETRY=true \
    TRIVY_CACHE_DIR=/tmp/trivy-cache \
    OW_RULES_DIR=/opt/overwatch/rules
RUN chmod 0755 /usr/local/bin/overwatch-scan \
 && useradd -r -u 10001 -m -d /home/overwatch overwatch
USER overwatch
WORKDIR /home/overwatch
# The source to scan is mounted read-only at /src (or passed with --target).
# NO CMD, deliberately. A CI platform that runs the image with no arguments (a Bitbucket
# Pipe, a Cloud Build step whose args were lost) configures it through OW_* variables, and
# with nothing configured the runner exits 2 ("nothing to scan"). `CMD ["--help"]` made that
# same misconfigured step print the usage and exit 0: a green build that scanned nothing.
# (Setting ENTRYPOINT also clears the CMD the base image declares.)
ENTRYPOINT ["/usr/local/bin/overwatch-scan"]
