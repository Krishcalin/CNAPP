# overwatch-cluster-runner — the in-cluster runner (AccuKnox parity P2.4, with P5.7).
#
# Build it with build.sh, never `docker build` on this directory by hand: build.sh stages the
# context (this file, the engine modules in modules.txt, the launcher, and the PyYAML wheel
# verified against deploy/scan-runner/engines.lock) and, with --offline, builds with
# --network=none.
#
# NOTHING IS DOWNLOADED HERE. The one third-party package (PyYAML, for a kubelet config
# written in YAML) arrives as a wheel whose sha256 is pinned, and is verified again below
# before it is installed. The base image is pinned by digest (the multi-arch index), the
# same one the overwatch-scan image uses. No `# syntax=` line: it makes BuildKit fetch a
# frontend image, which an offline build cannot.
ARG BASE_IMAGE=python:3.12-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b

FROM ${BASE_IMAGE}
LABEL org.opencontainers.image.title="overwatch-cluster-runner" \
      org.opencontainers.image.description="MonitorCloud in-cluster runner: node CIS and packages, running-image SBOM, in-cluster TLS posture and AI server discovery, pushed to your own hub" \
      org.opencontainers.image.licenses="GPL-3.0-only"
COPY wheels.sha256 /tmp/wheels.sha256
COPY wheels/ /tmp/wheels/
RUN set -eu; cd /tmp/wheels; sha256sum --check --strict /tmp/wheels.sha256; \
    python3 -m pip install --no-cache-dir --no-index --no-deps /tmp/wheels/*.whl; \
    rm -rf /tmp/wheels /tmp/wheels.sha256
COPY overwatch/ /opt/overwatch/
COPY licenses/ /usr/share/doc/overwatch-cluster-runner/
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
# The chart runs it as 65532 (the cluster runner) or nodeScan.runAsUser (the node scan); the
# image's own user is the same non-root id, so it is non-root whatever runs it.
RUN useradd -r -u 65532 -M -d /nonexistent -s /usr/sbin/nologin overwatch
USER 65532:65532
ENTRYPOINT ["python3", "-I", "/opt/overwatch/launcher.py"]
CMD ["--help"]
