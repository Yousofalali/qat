# syntax=docker/dockerfile:1
#
# QAT Aegis verifier/demo image built from a prebuilt Linux qat binary.
#
# Build context: the staging directory produced by
#   python packaging/aegis/scripts/stage-docker-context.py --qat-bin <linux-qat>
# which contains: qat, qat-aegis-smoke.sh, examples/*, LICENSE, NOTICE.
#
#   docker build -f packaging/aegis/docker/Dockerfile \
#     --build-arg VERSION=2.6.0 \
#     --build-arg REVISION="$(git rev-parse HEAD)" \
#     -t ghcr.io/yousofalali/qat:aegis-2.6.0 \
#     packaging/aegis/dist/docker-context
#
# The image only verifies bundles and demos offline. It is not a sandbox and
# does not claim that a recorder was honest. The qat binary is the signed Rust
# verifier; this image adds a non-root runtime and bundled example bundles.

ARG BASE_IMAGE=ubuntu:24.04
FROM ${BASE_IMAGE}

ARG VERSION=0.0.0
ARG REVISION=unknown

LABEL org.opencontainers.image.title="QAT Aegis verifier" \
      org.opencontainers.image.description="Offline verifier and demo image for QAT Aegis .aegis.json bundles and .qat-proof files; thin runtime around the signed qat binary" \
      org.opencontainers.image.authors="Yousof Al-Ali Al-Malkawi" \
      org.opencontainers.image.vendor="STEADYWRK" \
      org.opencontainers.image.url="https://qat.steadywrk.app" \
      org.opencontainers.image.source="https://github.com/Yousofalali/qat" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

RUN groupadd --system --gid 10001 qat \
    && useradd --system --uid 10001 --gid qat --home-dir /home/qat --create-home --shell /usr/sbin/nologin qat \
    && mkdir -p /opt/qat/examples /work \
    && chown qat:qat /home/qat /work

COPY qat /usr/local/bin/qat
COPY qat-aegis-smoke.sh /usr/local/bin/qat-aegis-smoke
COPY examples/ /opt/qat/examples/
COPY LICENSE NOTICE /opt/qat/

RUN chmod 0755 /usr/local/bin/qat /usr/local/bin/qat-aegis-smoke \
    && chmod 0644 /opt/qat/LICENSE /opt/qat/NOTICE /opt/qat/examples/*

ENV QAT_HOME=/home/qat
USER 10001:10001
WORKDIR /work

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/qat", "--version"]

ENTRYPOINT ["/usr/local/bin/qat"]
CMD ["aegis", "verify", "--json", "/opt/qat/examples/allowed.aegis.json"]
